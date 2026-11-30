// Chat acceptance driver (scripts/acceptance.mjs): runs @ai-privacy chat commands through the real handler inside an
// isolated VS Code, one step at a time, with scripted dialog answers. Results go to a JSON file; the script judges them.
import * as fs from "node:fs";
import * as vscode from "vscode";

interface Step {id: string; command?: string; prompt: string; timeoutS: number; accept?: string; pick?: boolean; input?: string; open?: string; prep?: {path: string; text: string}}
interface Result {id: string; command?: string; prompt: string; ms: number; status: "ok" | "timeout" | "error"; text: string; dialogs: string[]; buttons: string[]; error?: string}

type Writable = Record<string, unknown>;

export async function run(): Promise<void> {
  const trace = (text: string) => fs.appendFileSync(process.env.HUSHAVYR_ACCEPT_OUT + ".log", new Date().toISOString() + " " + text + "\n");
  process.on("unhandledRejection", e => trace("unhandledRejection: " + (e instanceof Error ? e.stack : String(e))));
  process.on("uncaughtException", e => trace("uncaughtException: " + (e instanceof Error ? e.stack : String(e))));
  try { await drive(trace); trace("driver finished"); } catch (e) { trace("driver failed: " + (e instanceof Error ? e.stack : String(e))); throw e; }
}

async function drive(trace: (text: string) => void): Promise<void> {
  const steps = JSON.parse(fs.readFileSync(process.env.HUSHAVYR_ACCEPT_STEPS!, "utf8")) as Step[];
  const outFile = process.env.HUSHAVYR_ACCEPT_OUT!;
  // The test profile turns built-in AI off (no GitHub sign-in); the extension sees the default, like a normal profile.
  const ws = vscode.workspace as unknown as Writable;
  const getConfiguration = vscode.workspace.getConfiguration.bind(vscode.workspace);
  ws.getConfiguration = (section?: string, scope?: vscode.ConfigurationScope) => {
    const config = getConfiguration(section, scope);
    if (section !== "chat") return config;
    // A wrapper, not a Proxy: VS Code's configuration object has a frozen "get".
    return {
      get: (key: string, fallback?: unknown) => key === "disableAIFeatures" ? false : config.get(key, fallback),
      has: (key: string) => config.has(key),
      inspect: (key: string) => config.inspect(key),
      update: (key: string, value: unknown, target?: vscode.ConfigurationTarget | boolean) => config.update(key, value, target)
    } as vscode.WorkspaceConfiguration;
  };
  const ext = vscode.extensions.getExtension("mathias82.hushavyr");
  if (!ext) throw new Error("extension not loaded");
  const api = await ext.activate() as {chatHandler?: vscode.ChatRequestHandler} | undefined;
  const handler = api?.chatHandler;
  if (!handler) throw new Error("chat handler not exposed (HUSHAVYR_ACCEPTANCE=1 missing)");

  const results: Result[] = [];
  const lmCalls: string[] = [];
  const win = vscode.window as unknown as Writable;
  let current: Step | undefined;
  let dialogs: string[] = [];
  // Only items matching the step's `accept` pattern are chosen; every other dialog is dismissed (Escape).
  const answer = (kind: string) => (message: unknown, ...rest: unknown[]): Thenable<unknown> => {
    const items = rest.filter(r => typeof r === "string" || (r && typeof r === "object" && "title" in (r as object))) as Array<string | {title: string}>;
    const title = (i: string | {title: string}) => typeof i === "string" ? i : i.title;
    dialogs.push(kind + ": " + String(message).slice(0, 300) + (items.length ? " [" + items.map(title).join(" | ") + "]" : ""));
    const pattern = current?.accept ? new RegExp(current.accept, "i") : undefined;
    return Promise.resolve(pattern ? items.find(i => pattern.test(title(i))) : undefined);
  };
  win.showInformationMessage = answer("info");
  win.showWarningMessage = answer("warning");
  win.showErrorMessage = answer("error");
  win.showQuickPick = (items: unknown) => Promise.resolve(items).then(list => {
    const all = (list ?? []) as Array<string | {label: string}>;
    dialogs.push("quickpick: " + all.slice(0, 8).map(i => typeof i === "string" ? i : i.label).join(" | "));
    return current?.pick ? all[0] : undefined;
  });
  win.showWorkspaceFolderPick = () => {
    dialogs.push("folderpick");
    return Promise.resolve(current?.pick ? vscode.workspace.workspaceFolders?.[0] : undefined);
  };
  win.showInputBox = (options?: {prompt?: string}) => {
    dialogs.push("input: " + (options?.prompt ?? ""));
    return Promise.resolve(current?.input);
  };
  // Cloud models must never be reached here: record the attempt and offer none.
  try { (vscode.lm as unknown as Writable).selectChatModels = (selector: unknown) => { lmCalls.push(JSON.stringify(selector ?? {})); return Promise.resolve([]); }; } catch { /* read-only */ }

  for (const step of steps) {
    current = step; dialogs = [];
    trace("step " + step.id);
    const folder = vscode.workspace.workspaceFolders?.[0];
    let setupError: string | undefined;
    try {
      if (step.prep && folder) await vscode.workspace.fs.writeFile(vscode.Uri.joinPath(folder.uri, step.prep.path), Buffer.from(step.prep.text));
      if (step.open && folder) await vscode.window.showTextDocument(await vscode.workspace.openTextDocument(vscode.Uri.joinPath(folder.uri, step.open)));
    } catch (e) { setupError = "harness setup: " + (e instanceof Error ? e.message : String(e)); }
    const parts: string[] = [], buttons: string[] = [], commands: vscode.Command[] = [];
    const stream = new Proxy({}, {get: (_t, name: string) => (value: unknown) => {
      if (name === "markdown") parts.push(typeof value === "string" ? value : (value as vscode.MarkdownString)?.value ?? "");
      else if (name === "button") { buttons.push((value as vscode.Command).title); commands.push(value as vscode.Command); }
      else if (name === "progress") parts.push("(progress) " + String(value) + "\n");
      else parts.push("(" + name + ") " + String((value as {fsPath?: string})?.fsPath ?? value) + "\n");
      return undefined;
    }}) as vscode.ChatResponseStream;
    const source = new vscode.CancellationTokenSource();
    const request = {prompt: step.prompt, command: step.command, references: [], toolReferences: [], toolInvocationToken: undefined} as unknown as vscode.ChatRequest;
    const started = Date.now();
    let status: Result["status"] = "ok", error: string | undefined = setupError;
    let timer: NodeJS.Timeout | undefined;
    try {
      const done = Promise.resolve(handler(request, {history: []} as unknown as vscode.ChatContext, stream, source.token));
      const timeout = new Promise<"timeout">(resolve => { timer = setTimeout(() => resolve("timeout"), step.timeoutS * 1000); });
      if (await Promise.race([done, timeout]) === "timeout") {
        status = "timeout";
        source.cancel();
        await Promise.race([done.catch(() => undefined), new Promise(r => setTimeout(r, 5000))]);
      }
      // A chat button matching `accept` is clicked like a user would (e.g. "Apply change").
      const click = status === "ok" && step.accept ? commands.find(c => new RegExp(step.accept!, "i").test(c.title)) : undefined;
      if (click) {
        parts.push("(clicked) " + click.title + "\n");
        const ran = Promise.resolve(vscode.commands.executeCommand(click.command, ...(click.arguments ?? [])));
        const left = Math.max(5000, step.timeoutS * 1000 - (Date.now() - started));
        if (await Promise.race([ran.then(() => "done"), new Promise(r => setTimeout(() => r("timeout"), left))]) === "timeout") status = "timeout";
      }
    } catch (e) {
      status = "error"; error = e instanceof Error ? e.stack ?? e.message : String(e);
    } finally { if (timer) clearTimeout(timer); }
    results.push({id: step.id, command: step.command, prompt: step.prompt, ms: Date.now() - started, status, text: parts.join(""), dialogs, buttons, error});
    fs.writeFileSync(outFile, JSON.stringify({results, lmCalls}, null, 1));
    // Diff previews are untitled documents; revert them so closing never asks to save.
    try {
      for (const doc of vscode.workspace.textDocuments) if (doc.isDirty && doc.isUntitled) {
        await vscode.window.showTextDocument(doc);
        await vscode.commands.executeCommand("workbench.action.revertAndCloseActiveEditor");
      }
      // Applied fixes, edits and undos leave the real file dirty; save like the user would before git commands.
      for (const doc of vscode.workspace.textDocuments) if (doc.isDirty && !doc.isUntitled) await doc.save();
      await vscode.commands.executeCommand("workbench.action.closeAllEditors");
    } catch (e) { trace("cleanup after " + step.id + ": " + (e instanceof Error ? e.stack : String(e))); }
  }
}
