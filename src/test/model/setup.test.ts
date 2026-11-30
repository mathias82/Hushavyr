import { test } from "node:test";
import { strict as assert } from "node:assert";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { Module } from "node:module";
import { LocalOllama, repairOllamaKey } from "../../model/ollama";
import { mkdtempSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { modelHint } from "../../review/review";

const stub = {window: undefined, workspace: undefined} as Record<string, unknown>;
const load = (Module as unknown as {_load: (name: string, ...args: unknown[]) => unknown})._load;
(Module as unknown as {_load: unknown})._load = function(this: unknown, name: string, ...args: unknown[]) {
  return name === "vscode" ? stub : load.call(this, name, ...args);
};
const {recommendedModel, detectTools, lowMemoryWarning, relevantTools, offerToolInstallation, osvDatabaseCommand, setupPlan} = require("../../model/setup") as typeof import("../../model/setup");

const ndjson = (...events: object[]) => new Response(events.map(e => JSON.stringify(e)).join("\n") + "\n");

test("ensureInstalled pulls a missing model, streams progress and rechecks", async () => {
  let installed = false;
  const progress: Array<number | undefined> = [];
  const client = new LocalOllama({model: "qwen2.5-coder:14b"}, async (url, init) => {
    if (url.endsWith("/api/tags")) return new Response(JSON.stringify({models: installed ? [{name: "qwen2.5-coder:14b"}] : []}));
    assert.ok(url.endsWith("/api/pull"));
    assert.equal(JSON.parse(String(init.body)).model, "qwen2.5-coder:14b");
    installed = true;
    return ndjson({status: "pulling", total: 200, completed: 50}, {status: "pulling", total: 200, completed: 200}, {status: "success"});
  });
  await client.ensureInstalled(undefined, percent => progress.push(percent));
  assert.deepEqual(progress, [0, 25, 100, undefined]);
});
test("ensureInstalled fails closed when the pull never reports success", async () => {
  const client = new LocalOllama({model: "qwen2.5-coder:14b"}, async url =>
    url.endsWith("/api/tags") ? new Response(JSON.stringify({models: []})) : ndjson({status: "pulling", total: 10, completed: 5}));
  await assert.rejects(client.ensureInstalled(), /Could not download/);
});
test("ensureInstalled reports why Ollama refused the pull", async () => {
  const failing = (error: string) => new LocalOllama({model: "qwen2.5-coder:14b"}, async url =>
    url.endsWith("/api/tags") ? new Response(JSON.stringify({models: []})) : ndjson({status: "pulling manifest"}, {error}));
  await assert.rejects(failing("pull model manifest: file does not exist").ensureInstalled(), /model: pull model manifest: file does not exist\. No cloud/);
  await assert.rejects(failing("open /Users/x/.ollama/id_ed25519: no such file or directory").ensureInstalled(), /restart Ollama/);
  await assert.rejects(failing('pull model manifest: 503: <!doctype html><html lang="en"><head><title id="pageTitle">Access Denied').ensureInstalled(),
    (e: Error) => /network blocks ollama\.com.*HTTPS_PROXY/.test(e.message) && !/<html/.test(e.message));
});
test("ensureInstalled does not pull when the server is unreachable", async () => {
  let pulls = 0;
  const client = new LocalOllama({model: "qwen2.5-coder:14b"}, async url => { if (url.endsWith("/api/pull")) pulls++; throw new Error("offline"); });
  await assert.rejects(client.ensureInstalled(), /unavailable/);
  assert.equal(pulls, 0);
  assert.equal(await client.isRunning(), false);
});
test("repairOllamaKey writes a missing Ollama key once, only at the expected path", () => {
  const home = mkdtempSync(join(tmpdir(), "hush-home-"));
  const key = join(home, ".ollama", "id_ed25519");
  const missing = new Error("open " + key + ": no such file or directory");
  assert.equal(repairOllamaKey(new Error("open /etc/id_ed25519: no such file or directory"), "http://127.0.0.1:11434", home), false);
  assert.equal(repairOllamaKey(new Error("disk full"), "http://127.0.0.1:11434", home), false);
  assert.equal(repairOllamaKey(missing, "http://127.0.0.1:11434", home), true);
  assert.match(readFileSync(key, "utf8"), /BEGIN PRIVATE KEY/);
  if (process.platform !== "win32") assert.equal(statSync(key).mode & 0o777, 0o600);
  assert.equal(repairOllamaKey(missing, "http://127.0.0.1:11434", home), false);
  const windowsHome = mkdtempSync(join(tmpdir(), "hush-home-"));
  assert.equal(repairOllamaKey(new Error("open " + join(windowsHome, ".ollama", "id_ed25519") + ": The system cannot find the file specified."), "http://127.0.0.1:11434", windowsHome), true);
});
test("setupPlan only runs analyzer installs this machine can perform", () => {
  const linux = {platform: "linux" as const, root: "/w", ollama: true, running: true, model: "m", modelReady: true, osvInstalled: false, osvDatabase: false,
    tools: ["trivy", "semgrep", "gitleaks", "osv-scanner"] as ("trivy" | "semgrep" | "gitleaks" | "osv-scanner")[]};
  assert.deepEqual(setupPlan({...linux, installers: {brew: false, pipx: true, go: false}}).map(s => s.command), ["pipx install semgrep"]);
  assert.deepEqual(setupPlan({...linux, installers: {brew: false, pipx: false, go: false}}), []);
  assert.deepEqual(setupPlan({...linux, installers: {brew: true, pipx: false, go: false}}).map(s => s.command.split(/ &&| -/)[0]),
    ["brew install trivy", "brew install semgrep", "brew install gitleaks", "brew install osv-scanner", "osv-scanner scan source"]);
});
test("recommendedModel scales with memory", () => {
  const gb = 1024 ** 3;
  assert.equal(recommendedModel(8 * gb), "qwen2.5-coder:3b");
  assert.equal(recommendedModel(16 * gb), "qwen2.5-coder:7b");
  assert.equal(recommendedModel(22 * gb), "qwen2.5-coder:14b");
  assert.equal(recommendedModel(24 * gb), "qwen3-coder:30b");
  assert.equal(recommendedModel(64 * gb), "qwen3-coder:30b");
  assert.equal(recommendedModel(32 * gb), "qwen3-coder:30b");
});
test("detectTools reports each missing binary", async () => {
  assert.deepEqual(await detectTools(async exe => exe === "semgrep" || exe === "spotbugs", "/none.jar", () => false),
    {semgrep: true, gitleaks: false, trivy: false, findsecbugs: false, bandit: false, gosec: false, "osv-scanner": false});
  const all = await detectTools(async () => true, "/plugin.jar", path => path === "/plugin.jar");
  assert.equal(Object.values(all).every(Boolean), true);
});
test("setup only offers analyzers the workspace can use", () => {
  const none = {semgrep: true, gitleaks: true, trivy: true, findsecbugs: false, bandit: false, gosec: false, "osv-scanner": false};
  assert.deepEqual(relevantTools(none, {python: true, go: false, jvm: false}), ["bandit", "osv-scanner"]);
  assert.deepEqual(relevantTools(none, {python: false, go: true, jvm: true}), ["findsecbugs", "gosec", "osv-scanner"]);
  assert.deepEqual(relevantTools({...none, "osv-scanner": true}, {python: false, go: false, jvm: false}), []);
});
test("installing OSV-Scanner needs consent, then asks separately before downloading its offline database", {skip: process.platform === "win32"}, async () => {
  const sent: string[] = [];
  const asked: string[] = [];
  const answers = ["Show install command", "Run install command", "Download database"];
  stub.window = {
    showInformationMessage: async (message: string) => { asked.push(message); return answers.shift(); },
    showWarningMessage: async (message: string) => { asked.push(message); return answers.shift(); },
    createTerminal: () => ({show() {}, sendText: (text: string) => sent.push(text)})
  };
  stub.workspace = {workspaceFolders: [{uri: {fsPath: "/work/it's here"}}]};
  await offerToolInstallation("osv-scanner");
  assert.equal(sent.length, 2);
  assert.match(sent[0], /osv-scanner/);
  assert.equal(sent[1], osvDatabaseCommand("/work/it's here"));
  assert.match(sent[1], /--offline-vulnerabilities --download-offline-databases --no-resolve/);
  assert.match(sent[1], /'\/work\/it'\\''s here'$/);
  assert.match(asked[2], /No code or dependency list is sent/);
  sent.length = 0;
  answers.push("Not now");
  await offerToolInstallation("bandit");
  assert.deepEqual(sent, []);
});
test("modelHint only nudges small models with no AI findings", () => {
  const empty = {findings: [], rejected: 0, proposed: 0};
  assert.match(modelHint("qwen2.5-coder:7b", empty), /larger local model/);
  assert.equal(modelHint("qwen2.5-coder:14b", empty), "");
  assert.equal(modelHint("llama3", empty), "");
  assert.equal(modelHint("qwen2.5-coder:7b", {...empty, error: "bad"}), "");
});
test("source has no double-escaped newline, quote or bracket sequences", () => {
  const dir = join(__dirname, "..", "..", "..", "src");
  const files = readdirSync(dir, {recursive: true}).map(String).filter(f => f.endsWith(".ts") && !f.startsWith("test") && !f.startsWith("terminal"));
  for (const file of files) {
    assert.doesNotMatch(readFileSync(join(dir, file), "utf8"), /\\\\[nr`\[\]]/, file);
  }
});
test("lowMemoryWarning flags models that will not fit", () => {
  const gb = 1024 ** 3;
  assert.match(lowMemoryWarning("qwen2.5-coder:32b", 16 * gb), /needs about/);
  assert.equal(lowMemoryWarning("qwen2.5-coder:14b", 24 * gb), "");
  assert.equal(lowMemoryWarning("llama3", 8 * gb), "");
});

import {configuredModel, verifyModeFor} from "../../model/model";
test("uses an explicit model setting, otherwise the best fit for memory", () => {
  const GB = 1024 ** 3;
  const unset = {inspect: () => ({}), get: <T>(_k: string, f: T) => f};
  assert.equal(configuredModel(unset, 22 * GB), "qwen2.5-coder:14b");
  assert.equal(configuredModel(unset, 8 * GB), "qwen2.5-coder:3b");
  assert.equal(configuredModel({...unset, inspect: () => ({globalValue: "deepseek-coder-v2:16b"})}, 64 * GB), "deepseek-coder-v2:16b");
});

test("review depth follows memory unless set", () => {
  const {autoDepth, configuredDepth} = require("../../model/model") as typeof import("../../model/model");
  const gb = 1024 ** 3;
  assert.equal(autoDepth(8 * gb), "light");
  assert.equal(autoDepth(16 * gb), "fast");
  assert.equal(autoDepth(32 * gb), "thorough");
  assert.equal(autoDepth(32 * gb, "qwen2.5-coder:14b"), "thorough");
  assert.equal(autoDepth(32 * gb, "qwen3-coder:30b"), "fast");
  const config = (value: string) => ({get: <T>(_key: string, fallback?: T) => (value || fallback) as T});
  assert.equal(configuredDepth(config(""), 8 * gb), "light");
  assert.equal(configuredDepth(config("auto"), 32 * gb), "thorough");
  assert.equal(configuredDepth(config("thorough"), 8 * gb), "thorough");
});

test("setup offers curated, recommended and locally installed models, and accepts any local model name", () => {
  const {modelChoices, isLocalModelName} = require("../../model/model") as typeof import("../../model/model");
  const choices = modelChoices("qwen2.5-coder:7b", "qwen2.5-coder:14b", ["codestral:22b", "qwen2.5-coder:7b"]);
  assert.deepEqual(choices.slice(0, 2), [{label: "qwen2.5-coder:7b", tags: ["current", "installed"]}, {label: "qwen2.5-coder:14b", tags: ["recommended"]}]);
  assert.deepEqual(choices.at(-1), {label: "codestral:22b", tags: ["installed"]});
  assert.equal(new Set(choices.map(c => c.label)).size, choices.length);
  assert.deepEqual(["codestral", "user/model:q4_K_M", "gpt-oss:120b-cloud", "bad name", "x; rm -rf"].map(isLocalModelName), [true, true, false, false, false]);
});

test("setupPlan installs and starts Ollama, downloads the model and installs the chosen analyzers in order; a ready machine needs nothing", () => {
  const fresh = {platform: "darwin" as const, root: "/w", ollama: false, installer: "brew install ollama", running: false, model: "qwen2.5-coder:7b",
    modelReady: false, tools: ["semgrep", "osv-scanner"] as ("semgrep" | "osv-scanner")[], osvInstalled: false, osvDatabase: false};
  assert.deepEqual(setupPlan(fresh).map(s => s.kind + ": " + s.command.split(" -")[0]),
    ["ollama-install: brew install ollama", "ollama-start: ollama serve", "model: ollama pull qwen2.5-coder:7b", "tool: brew install semgrep", "tool: brew install osv-scanner", "osv-database: osv-scanner scan source"]);
  assert.deepEqual(setupPlan({...fresh, ollama: true, running: true, modelReady: true, tools: [], osvDatabase: true}), []);
  // Installed but stopped (the common case after a reboot): only the server is started.
  assert.deepEqual(setupPlan({...fresh, ollama: true, modelReady: true, tools: [], osvDatabase: true}).map(s => s.kind), ["ollama-start"]);
  assert.deepEqual(setupPlan({...fresh, platform: "win32", installer: "winget install --id Ollama.Ollama --exact"}).map(s => s.kind), ["ollama-install", "ollama-start", "model"]);
});

test("the 32b judge is offered only to smaller models on machines that can hold it, and only when installed", async () => {
  const {judgeFits, localJudge} = await import("../../model/model");
  const gb = 1024 ** 3;
  assert.equal(judgeFits("qwen2.5-coder:14b", 48 * gb), true);
  assert.equal(judgeFits("qwen2.5-coder:14b", 24 * gb), false);
  assert.equal(judgeFits("qwen2.5-coder:7b", 16 * gb), false);
  assert.equal(judgeFits("qwen2.5-coder:32b", 64 * gb), false);
  assert.equal(judgeFits("llama3", 64 * gb), false);
  const {LocalOllama} = await import("../../model/ollama");
  const client = (names: string[]) => new LocalOllama({model: "qwen2.5-coder:14b"}, async () => new Response(JSON.stringify({models: names.map(name => ({name}))})));
  assert.ok(await localJudge(client(["qwen2.5-coder:14b", "qwen2.5-coder:32b"]), "qwen2.5-coder:14b", "auto", 48 * gb));
  assert.equal(await localJudge(client(["qwen2.5-coder:14b"]), "qwen2.5-coder:14b", "auto", 48 * gb), undefined);
  assert.equal(await localJudge(client(["qwen2.5-coder:32b"]), "qwen2.5-coder:14b", "off", 48 * gb), undefined);
});

test("small models check only hedged findings; 14b keeps the full second pass; 30b and larger skip it", () => {
  assert.equal(verifyModeFor("qwen2.5-coder:7b"), "hedged");
  assert.equal(verifyModeFor("qwen2.5-coder:3b"), "hedged");
  assert.equal(verifyModeFor("qwen2.5-coder:14b"), "batch");
  assert.equal(verifyModeFor("qwen3-coder:30b"), "none");
  assert.equal(verifyModeFor("hf.co/user/securecoder-30b-pro-GGUF:Q4_K_M"), "none", "Hugging Face names carry the size in the repo name");
  assert.equal(verifyModeFor("hf.co/user/Nova-Qwen2.5-14B-Coder-GGUF:Q4_K_M"), "batch");
  assert.equal(verifyModeFor("codellama"), "batch");
});

test("VS Code with no model set uses an installed model instead of downloading a larger recommendation", async () => {
  const {createServer} = await import("node:http");
  const {installedModel} = await import("../../model/model");
  const gb = 1024 ** 3;
  let names = ["qwen2.5-coder:14b"];
  const server = createServer((_, res) => res.end(JSON.stringify({models: names.map(name => ({name}))})));
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  const endpoint = "http://127.0.0.1:" + (server.address() as {port: number}).port;
  const config = (ollamaModel = "") => ({inspect: () => ({globalValue: ollamaModel}), get: <T>(key: string, fallback: T) => (key === "ollamaEndpoint" ? endpoint : fallback) as T});
  try {
    assert.equal(await installedModel(config(), 24 * gb), "qwen2.5-coder:14b");
    names = ["qwen2.5-coder:14b", "qwen3-coder:30b"];
    assert.equal(await installedModel(config(), 24 * gb), "qwen3-coder:30b");
    assert.equal(await installedModel(config("qwen2.5-coder:7b"), 24 * gb), "qwen2.5-coder:7b");
  } finally { server.close(); }
});

test("start at login: one login item per OS that runs ollama serve with the server env, skipped when an installer already made one", () => {
  const {autostartPaths, autostartReady, autostartContent, findOllama} = require("../../model/ollamaAutostart") as typeof import("../../model/ollamaAutostart");
  const env = {APPDATA: "C:\\Users\\u\\AppData\\Roaming", LOCALAPPDATA: "C:\\Users\\u\\AppData\\Local", PATH: ""};
  assert.equal(autostartPaths("darwin", "/Users/u", {})?.file, "/Users/u/Library/LaunchAgents/dev.hushavyr.ollama.plist");
  assert.equal(autostartPaths("linux", "/home/u", {})?.file, "/home/u/.config/systemd/user/hushavyr-ollama.service");
  assert.match(autostartPaths("win32", "C:\\Users\\u", env)?.file ?? "", /Startup.hushavyr-ollama\.vbs$/);
  assert.equal(autostartReady("darwin", "/Users/u", {}, () => false), false);
  assert.equal(autostartReady("linux", "/home/u", {}, path => path === "/etc/systemd/system/ollama.service"), true);
  assert.equal(autostartReady("win32", "C:\\Users\\u", env, path => path.endsWith("Ollama.lnk")), true);
  assert.equal(autostartReady("aix", "/u", {}, () => false), true);

  const plist = autostartContent("darwin", "/opt/homebrew/bin/ollama");
  assert.match(plist, /<string>\/opt\/homebrew\/bin\/ollama<\/string><string>serve<\/string>/);
  assert.match(plist, /<key>OLLAMA_FLASH_ATTENTION<\/key><string>1<\/string><key>OLLAMA_KV_CACHE_TYPE<\/key><string>q8_0<\/string>/);
  assert.match(plist, /<key>RunAtLoad<\/key><true\/>/);
  const unit = autostartContent("linux", "/usr/local/bin/ollama");
  assert.match(unit, /ExecStart="\/usr\/local\/bin\/ollama" serve\nEnvironment=OLLAMA_FLASH_ATTENTION=1\nEnvironment=OLLAMA_KV_CACHE_TYPE=q8_0/);
  assert.match(unit, /WantedBy=default\.target/);
  const vbs = autostartContent("win32", "C:\\Program Files\\Ollama\\ollama.exe");
  assert.match(vbs, /Environment\("Process"\)\("OLLAMA_KV_CACHE_TYPE"\) = "q8_0"/);
  assert.match(vbs, /Run """C:\\Program Files\\Ollama\\ollama\.exe"" serve", 0, False/);

  // Login services do not get the shell PATH, so the item needs the absolute path.
  assert.equal(findOllama("darwin", {PATH: "/usr/bin"}, path => path === "/opt/homebrew/bin/ollama"), "/opt/homebrew/bin/ollama");
  assert.equal(findOllama("linux", {PATH: "/x/bin"}, path => path === "/x/bin/ollama"), "/x/bin/ollama");
  assert.equal(findOllama("linux", {PATH: ""}, () => false), undefined);

  const ready = {platform: "linux" as const, ollama: true, running: true, model: "m", modelReady: true, tools: [], osvInstalled: false, osvDatabase: false};
  assert.deepEqual(setupPlan(ready), []);
  assert.deepEqual(setupPlan({...ready, running: false, modelReady: false, startAtLogin: true}).map(s => s.kind), ["ollama-start", "ollama-autostart", "model"]);
});
