#!/usr/bin/env node
// Release acceptance: every terminal and chat slash command, on a small sample project per language and on real
// projects (read-only), with the real local model. Any error, crash, wrong output or timeout fails the run.
// Publishing (scripts/publish.mjs, marketplace.yml) requires a passing acceptance/report.json for the exact sources.
//
//   npm run acceptance                         all languages, terminal + chat, real projects from HUSHAVYR_ACCEPT_PROJECTS
//   npm run acceptance -- --langs java,go --only terminal
//   npm run acceptance -- --next              only the next unit not yet passed (one language, one channel), then stop
//   npm run acceptance -- --fresh             forget earlier results for these sources
//
// Every unit (channel + language/project) is saved in acceptance/partial/ as soon as it finishes; later runs skip units
// that already passed for the same sources, so the work can be split into small runs. The report is built from all
// saved units. The chat channel refuses to start while your own VS Code is open (two VS Codes + the model freeze a
// 24 GB Mac); pass --allow-open-vscode to override.
//
// Real projects (colon separated paths) are only read: write commands run on sample copies. Their git status must be
// identical afterwards. Nothing is sent to the cloud: Copilot is a local fake that records calls, chat models are stubbed.
import {spawn, execFileSync} from "node:child_process";
import {mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, readdirSync, rmSync} from "node:fs";
import {join, dirname, basename, extname, resolve} from "node:path";
import {tmpdir} from "node:os";
import {createRequire} from "node:module";
import {fileURLToPath} from "node:url";
import {sourceHash} from "./acceptance-hash.mjs";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const require = createRequire(import.meta.url);
const args = process.argv.slice(2);
const opt = (name, fallback) => { const i = args.indexOf("--" + name); return i >= 0 ? args[i + 1] : fallback; };
const LANGS = opt("langs", "java,javascript,typescript,python,go,csharp,swift,objectivec").split(",");
const ONLY = opt("only", "terminal,chat").split(",");
const MODEL = opt("model", process.env.HUSHAVYR_MODEL || "qwen2.5-coder:14b");
const ENDPOINT = process.env.HUSHAVYR_OLLAMA_ENDPOINT || "http://127.0.0.1:11434";
const PROJECTS = (opt("projects", process.env.HUSHAVYR_ACCEPT_PROJECTS || "")).split(":").filter(Boolean);
const MODEL_S = Number(opt("model-timeout", "300")), SCAN_S = Number(opt("scan-timeout", "900")), QUICK_S = 60;
const flag = name => args.includes("--" + name);
const ALL_LANGS = ["java", "javascript", "typescript", "python", "go", "csharp", "swift", "objectivec"];
const PARTIAL = join(ROOT, "acceptance", "partial");
const WORK = mkdtempSync(join(tmpdir(), "hush-accept-"));
let chatRuns = 0;
const log = (...m) => console.log(new Date().toISOString().slice(11, 19), ...m);
const sh = (cmd, argv, cwd) => execFileSync(cmd, argv, {cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"]});
const GIT_ENV = {GIT_AUTHOR_NAME: "Acceptance", GIT_AUTHOR_EMAIL: "acceptance@example.invalid", GIT_COMMITTER_NAME: "Acceptance", GIT_COMMITTER_EMAIL: "acceptance@example.invalid"};

// Crashes, model failures and timeouts are never a valid answer, whatever the command.
// Crash and failure markers only, never words a correct model answer can contain ("unhandled exceptions", "returns undefined").
const REJECT = /^(?:Uncaught )?(?:TypeError|ReferenceError|RangeError|SyntaxError): |UnhandledPromiseRejection|ERR_UNHANDLED_REJECTION|\b(?:ECONNREFUSED|ECONNRESET)\b|Local request failed|\bat \S+ \(\S+\.js:\d+:\d+\)|timed out|Unknown command|^undefined$/m;

/** One step per slash command. {file} and {name} come from the sample or project; write steps run only on copies. */
function steps(file, name, {write}) {
  // Chat /scan reviews every file with the model: on a real project (hundreds of files) that takes far longer.
  const m = MODEL_S, s = write ? SCAN_S : Math.max(SCAN_S, Number(opt("project-scan-timeout", "3600"))), q = QUICK_S;
  const all = [
    {id: "help", t: "/help", c: {command: "help", prompt: ""}, to: q, expect: "review"},
    {id: "help-cmd", t: "/help fix", c: {command: "help", prompt: "fix"}, to: q, expect: "fix"},
    {id: "model", t: "/model", c: {command: "model", prompt: ""}, to: q, expect: "qwen|model"},
    {id: "setup", t: "/setup", c: {command: "setup", prompt: ""}, to: m},
    {id: "find", t: "/find " + name, c: {command: "find", prompt: name}, to: m, expect: name},
    {id: "review", t: "/review " + file, c: {command: "review", prompt: file}, to: m, expect: "\\[1\\]|####|no (?:issues|bugs|problems|findings)|looks (?:fine|correct|good)"},
    {id: "findings", t: "/findings", c: {command: "findings", prompt: ""}, to: q},
    {id: "explain-n", t: "/explain 1", c: {command: "explain", prompt: "1"}, to: m},
    {id: "explain-file", t: "/explain " + file, c: {command: "explain", prompt: file}, to: m},
    {id: "explain-name", t: "/explain " + name + " what can go wrong?", c: {command: "explain", prompt: name + " what can go wrong?"}, to: m},
    {id: "explain-project", t: "/explain", c: {command: "explain", prompt: "the project"}, to: m},
    {id: "question", t: "what does " + file + " do?", c: {prompt: "what does " + file + " do?"}, to: m},
    {id: "fix-n", t: "/fix 1", c: {command: "fix", prompt: "1"}, to: m, answers: ["n"]},
    {id: "improve-no", t: "/improve " + file, c: {command: "improve", prompt: file}, to: m, answers: ["n"]},
    {id: "edit-no", t: "/edit " + name + " add input validation", c: {command: "edit", prompt: name + " add input validation"}, to: m, answers: ["n"]},
    {id: "prove", t: "/prove 1", c: {command: "prove", prompt: "1"}, to: m, answers: ["n"]},
    {id: "security", t: "/security", c: {command: "security", prompt: ""}, to: s},
    {id: "secrets", t: "/secrets", c: {command: "secrets", prompt: ""}, to: s},
    {id: "dependencies", t: "/dependencies", c: {command: "dependencies", prompt: ""}, to: s},
    {id: "gitleaks", t: "/gitleaks", c: {command: "gitleaks", prompt: ""}, to: s},
    {id: "scan", t: "/scan", c: {command: "scan", prompt: ""}, to: s},
    {id: "scan-changed", t: "/scan-changed", c: {command: "scan-changed", prompt: ""}, to: s},
    {id: "review-changes", t: "/review-changes", c: {command: "review-changes", prompt: ""}, to: m},
    {id: "review-diff", t: "/review diff", c: {command: "review", prompt: "diff"}, to: m},
    {id: "test-no", t: "/test", c: {command: "test", prompt: ""}, to: q, answers: ["n"]},
    {id: "commits", t: "/commits", c: {command: "commits", prompt: ""}, to: q},
    {id: "log", t: "/log", c: null, to: q},
    {id: "gitcommits", t: "/gitcommits", c: null, to: q},
    {id: "diff", t: "/diff", c: {command: "diff", prompt: ""}, to: q},
    {id: "branches", t: "/branches", c: {command: "branches", prompt: ""}, to: q},
    {id: "escalate-suggest", t: "/escalate suggest off", c: null, to: q},
    {id: "escalate-suggest-on", t: "/escalate suggest on", c: null, to: q},
    {id: "escalate-no", t: "/escalate " + file + ":1-5", c: {command: "escalate", prompt: file + ":1-5"}, to: m, answers: ["n", "n"]},
    {id: "update-db", t: "/update-db", c: {command: "update-db", prompt: ""}, to: s, answers: ["n"]},
    {id: "auto", t: null, c: {command: "auto", prompt: "is " + file + " safe?"}, to: m},
  ];
  const writes = [
    {id: "edit-apply", t: "/edit " + file + " add a one-line comment at the top that describes the file", c: {command: "edit", prompt: file + " add a one-line comment at the top that describes the file", accept: "^apply|^yes"}, to: m, answers: ["y"]},
    {id: "review-changes-after-edit", t: "/review-changes", c: {command: "review-changes", prompt: ""}, to: m},
    {id: "undo", t: "/undo", c: {command: "undo", prompt: "", accept: "undo|restore|yes"}, to: q, expect: "restored", answers: ["y"]},
    {id: "improve-apply", t: "/improve " + file, c: {command: "improve", prompt: file, accept: "^apply|^yes"}, to: m, answers: ["y"]},
    {id: "undo-improve", t: "/undo", c: {command: "undo", prompt: "", accept: "undo|restore|yes"}, to: q, expect: "restored|nothing to undo", answers: ["y"]},
    {id: "review-again", t: "/review " + file, c: {command: "review", prompt: file}, to: m},
    {id: "dismiss", t: "/dismiss 1 acceptance test", c: {command: "dismiss", prompt: "1 acceptance test"}, to: q, expect: "hidden|dismissed|no findings? (yet)?", answers: ["y"]},
    {id: "branch", prep: {path: "ACCEPTANCE.md", text: "Acceptance run change.\n"}, t: "/branch acceptance-branch", c: {command: "branch", prompt: "acceptance-branch", accept: "create|yes|switch"}, to: q, answers: ["y"]},
    {id: "commit", t: "/commit acceptance commit", c: {command: "commit", prompt: "acceptance commit", accept: "^commit|yes"}, to: m, answers: ["y", "y"]},
    {id: "pr", t: "/pr", c: {command: "pr", prompt: ""}, to: m, expect: "Title:", answers: ["n", "n"]},
    {id: "push", t: "/push", c: {command: "push", prompt: "", accept: "^push|yes"}, to: q, answers: ["y", "y"]},
    {id: "clear", t: "/clear", c: null, to: q},
  ];
  return write ? all.concat(writes) : all;
}

// ---------- samples: one small git repository per language, built from the benchmark bug fixtures ----------
const FIXTURE_FILE = {java: "java", javascript: "javascript", typescript: "typescript", python: "python", go: "go", csharp: "csharp", swift: "swift", objectivec: "objectivec"};
function sample(lang, tag = lang) {
  const cases = JSON.parse(readFileSync(join(ROOT, "benchmarks", "review-cases", FIXTURE_FILE[lang] + ".json"), "utf8"))
    .filter(c => /-bug$/.test(c.id) && c.sources.length === 1).slice(0, 2);
  const dir = join(WORK, "sample-" + tag), origin = join(WORK, "origin-" + tag + ".git");
  mkdirSync(dir, {recursive: true});
  for (const c of cases) writeFileSync(join(dir, c.sources[0].path), c.sources[0].text + "\n");
  if (lang === "go") writeFileSync(join(dir, "go.mod"), "module example.com/sample\n\ngo 1.21\n");
  const env = {...process.env, ...GIT_ENV};
  const git = (...a) => execFileSync("git", a, {cwd: dir, env, stdio: "ignore"});
  git("init", "-q", "-b", "main"); git("add", "-A"); git("commit", "-qm", "sample");
  execFileSync("git", ["init", "-q", "--bare", origin]);
  git("remote", "add", "origin", origin); git("push", "-q", "-u", "origin", "main");
  const file = cases[0].sources[0].path;
  return {dir, file, name: basename(file, extname(file))};
}

/** A representative source file of a real project: tracked, not a test, 60-250 lines, first in path order. */
function pickProjectFile(dir) {
  const files = sh("git", ["ls-files"], dir).split("\n").filter(f => /\.(?:java|kt|ts|js|py|go|cs|swift|m)$/.test(f) && !/(?:^|\/)(?:test|tests|__tests__)\/|Test\.|\.test\.|_test\./.test(f)).sort();
  for (const f of files) {
    const lines = readFileSync(join(dir, f), "utf8").split("\n").length;
    if (lines >= 60 && lines <= 250) return {file: f, name: basename(f, extname(f))};
  }
  throw new Error("no representative source file in " + dir);
}

// ---------- terminal driver: one command at a time, answers only when Hushavyr asks ----------
async function terminal(cwd, list, env) {
  const results = [];
  let proc, buffer = "", waiters = [];
  const start = () => {
    buffer = "";
    proc = spawn(join(ROOT, "bin", "hushavyr"), [], {cwd, env: {...process.env, ...GIT_ENV, ...env, HUSHAVYR_PROTOCOL: "1", NO_COLOR: "1"}, stdio: ["pipe", "pipe", "pipe"]});
    const feed = d => { buffer += d.toString(); for (const w of waiters.splice(0)) w(); };
    proc.stdout.on("data", feed); proc.stderr.on("data", feed);
    proc.on("exit", () => { proc.exited = true; for (const w of waiters.splice(0)) w(); });
  };
  const next = async (deadline) => {
    for (;;) {
      const m = /\n@@hushavyr:(ready|ask)\n/.exec(buffer);
      if (m) { const text = buffer.slice(0, m.index); buffer = buffer.slice(m.index + m[0].length); return {kind: m[1], text}; }
      if (proc.exited) { const text = buffer; buffer = ""; return {kind: "exit", text}; }
      const left = deadline - Date.now();
      if (left <= 0) return {kind: "timeout", text: buffer};
      await new Promise(r => { waiters.push(r); setTimeout(r, Math.min(left, 1000)); });
    }
  };
  start();
  await next(Date.now() + 60000);
  for (const step of list.filter(s => s.t)) {
    const began = Date.now(), deadline = began + step.to * 1000, answers = [...(step.answers ?? [])];
    let text = "", status = "ok";
    if (step.prep) writeFileSync(join(cwd, step.prep.path), step.prep.text);
    proc.stdin.write(step.t + "\n");
    for (;;) {
      const r = await next(deadline);
      text += r.text;
      if (r.kind === "ready") break;
      if (r.kind === "ask") { const a = answers.shift() ?? "n"; text += "\n[answered " + a + "]\n"; proc.stdin.write(a + "\n"); continue; }
      status = r.kind === "timeout" ? "timeout" : "crash";
      break;
    }
    results.push({id: step.id, input: step.t, ms: Date.now() - began, status, text});
    log("  terminal", step.id, status, Math.round((Date.now() - began) / 1000) + "s");
    if (status !== "ok") { proc.kill("SIGKILL"); start(); await next(Date.now() + 60000); }
  }
  proc.stdin.end("exit\n");
  return results;
}

// ---------- chat driver: the real @ai-privacy handler in an isolated VS Code ----------
async function chat(workspace, list, {language = "en", tag}) {
  const {runTests} = require("@vscode/test-electron");
  // Short directory name: VS Code's IPC socket path must stay under 103 characters.
  const base = join(WORK, "v" + ++chatRuns), ud = join(base, "ud"), out = join(base, "out.json"), stepsFile = join(base, "steps.json");
  mkdirSync(join(ud, "User"), {recursive: true});
  writeFileSync(join(ud, "User", "settings.json"), JSON.stringify({
    "aiPrivacyRouter.ollamaModel": MODEL, "aiPrivacyRouter.ollamaEndpoint": ENDPOINT, "aiPrivacyRouter.language": language,
    "security.workspace.trust.enabled": false, "git.openRepositoryInParentFolders": "never", "workbench.startupEditor": "none",
    // Built-in Copilot off: no GitHub sign-in prompt, less memory. The driver calls the handler directly and shows the
    // extension the default (false) for this setting, so command behaviour is the same as in a normal profile.
    "chat.disableAIFeatures": true, "telemetry.telemetryLevel": "off", "update.mode": "none", "extensions.autoCheckUpdates": false,
    "workbench.enableExperiments": false, "git.autofetch": false}));
  writeFileSync(stepsFile, JSON.stringify(list.filter(s => s.c).map(s => ({id: s.id, timeoutS: s.to, open: s.open, prep: s.prep, ...s.c}))));
  const started = Date.now();
  try {
    await runTests({version: process.env.VSCODE_TEST_VERSION || "stable", extensionDevelopmentPath: ROOT,
      extensionTestsPath: join(ROOT, "dist", "e2e", "acceptance", "index"),
      launchArgs: [workspace, "--disable-extensions", "--disable-workspace-trust", "--skip-welcome", "--skip-release-notes", "--disable-gpu", "--user-data-dir=" + ud, "--extensions-dir=" + join(base, "ext")],
      extensionTestsEnv: {...GIT_ENV, HUSHAVYR_ACCEPTANCE: "1", HUSHAVYR_ACCEPT_STEPS: stepsFile, HUSHAVYR_ACCEPT_OUT: out}});
  } catch (e) {
    log("  chat run ended with", String(e).slice(0, 200));
    if (existsSync(out + ".log")) log("  driver trace:\n" + readFileSync(out + ".log", "utf8").split("\n").slice(-6).join("\n"));
  }
  const data = existsSync(out) ? JSON.parse(readFileSync(out, "utf8")) : {results: [], lmCalls: []};
  for (const r of data.results) log("  chat", r.id, r.status, Math.round(r.ms / 1000) + "s");
  const ran = new Set(data.results.map(r => r.id));
  for (const s of list.filter(s => s.c && !ran.has(s.id))) data.results.push({id: s.id, status: "not-run", text: "", ms: 0});
  log("  chat total", Math.round((Date.now() - started) / 1000) + "s");
  return data;
}

function judge(step, r) {
  if (r.status !== "ok") return r.status;
  const text = (r.text ?? "") + "\n" + (r.error ?? "") + "\n" + (r.dialogs ?? []).filter(d => d.startsWith("error:")).join("\n");
  const bad = REJECT.exec(text);
  if (bad) return "rejected: " + bad[0].trim().slice(0, 80);
  if (!text.trim() && !(r.dialogs ?? []).length) return "empty answer";
  if (step.expect && !new RegExp(step.expect, "i").test(text)) return "missing: " + step.expect;
  return undefined;
}

const partialFile = unit => join(PARTIAL, unit.channel + "-" + unit.target.replace(/\W+/g, "_") + ".json");

/** Saved unit results for these exact sources; results for other sources are stale and removed. */
function loadPartials(hash) {
  const map = new Map();
  for (const f of existsSync(PARTIAL) ? readdirSync(PARTIAL).filter(f => f.endsWith(".json")) : []) {
    const u = JSON.parse(readFileSync(join(PARTIAL, f), "utf8"));
    if (u.sourceHash === hash) map.set(u.channel + ":" + u.target, u); else rmSync(join(PARTIAL, f));
  }
  return map;
}

function gitState(dir) {
  return sh("git", ["status", "--porcelain", "--ignored"], dir) + sh("git", ["rev-parse", "HEAD"], dir) + sh("git", ["stash", "list"], dir);
}

async function main() {
  log("work dir", WORK);
  execFileSync("npm", ["run", "build"], {cwd: ROOT, stdio: "inherit"});
  execFileSync("npx", ["tsc", "-p", "e2e"], {cwd: ROOT, stdio: "inherit"});
  const tags = await fetch(ENDPOINT + "/api/tags").then(r => r.json()).catch(() => undefined);
  if (!tags?.models?.some(m => m.name === MODEL)) throw new Error("Ollama is not running at " + ENDPOINT + " or " + MODEL + " is not installed");
  const cfg = join(WORK, "config"), sent = join(WORK, "SENT.log"), fake = join(WORK, "fakecopilot.sh");
  mkdirSync(cfg);
  writeFileSync(join(cfg, "config.json"), JSON.stringify({model: MODEL, suggestEscalation: true}));
  writeFileSync(fake, "#!/bin/sh\necho \"SENT $*\" >> '" + sent + "'; cat > /dev/null; echo 'fake copilot answer'\n", {mode: 0o755});
  const env = {HUSHAVYR_CONFIG_DIR: cfg, HUSHAVYR_COPILOT: fake, HUSHAVYR_MODEL: MODEL, HUSHAVYR_OLLAMA_ENDPOINT: ENDPOINT};
  const hash = sourceHash(ROOT);
  if (flag("fresh")) rmSync(PARTIAL, {recursive: true, force: true});
  mkdirSync(PARTIAL, {recursive: true});
  const saved = loadPartials(hash.hash);
  const sentCount = () => existsSync(sent) ? readFileSync(sent, "utf8").trim().split("\n").filter(Boolean).length : 0;
  const rowsOf = (list, results) => {
    const byId = new Map(list.map(s => [s.id, s]));
    return results.map(r => ({...r, failure: judge(byId.get(r.id) ?? {}, r)}));
  };
  const units = [];
  for (const lang of LANGS) {
    if (ONLY.includes("terminal")) units.push({channel: "terminal", target: lang, run: async () => {
      const s = sample(lang), list = steps(s.file, s.name, {write: true});
      log("terminal", lang, s.file);
      return {rows: rowsOf(list, await terminal(s.dir, list, env))};
    }});
    if (ONLY.includes("chat")) units.push({channel: "chat", target: lang, run: async () => {
      const s = sample(lang, lang + "-chat");
      const list = steps(s.file, s.name, {write: true}).map(x => x.id === "review" ? {...x, open: s.file} : x);
      log("chat", lang, s.file);
      const data = await chat(s.dir, list, {tag: lang});
      return {rows: rowsOf(list, data.results), lmCalls: data.lmCalls};
    }});
  }
  // Greek UI: every chat slash command, in every language.
  for (const lang of LANGS) if (ONLY.includes("chat")) units.push({channel: "chat", target: lang + " (el)", run: async () => {
    const s = sample(lang, lang + "-el");
    const list = steps(s.file, s.name, {write: true});
    log("chat", lang, "Greek UI");
    const data = await chat(s.dir, list, {language: "el", tag: lang + "-el"});
    return {rows: rowsOf(list, data.results), lmCalls: data.lmCalls};
  }});
  for (const [i, project] of PROJECTS.entries()) {
    const label = "project-" + (i + 1);
    for (const channel of ["terminal", "chat"].filter(c => ONLY.includes(c))) units.push({channel, target: label, run: async () => {
      const before = gitState(project), p = pickProjectFile(project), list = steps(p.file, p.name, {write: false});
      log(channel, label, "(read-only)");
      const rows = channel === "terminal" ? rowsOf(list, await terminal(project, list, env)) : undefined;
      const data = channel === "chat" ? await chat(project, list, {tag: label}) : undefined;
      const unchanged = gitState(project) === before;
      log(label, unchanged ? "unchanged" : "CHANGED");
      return {rows: [...(rows ?? rowsOf(list, data.results)), {id: "project-unchanged", status: "ok", failure: unchanged ? undefined : "real project changed"}], lmCalls: data?.lmCalls};
    }});
  }
  if (units.some(u => u.channel === "chat") && !flag("allow-open-vscode")) {
    const open = sh("ps", ["-axo", "command"]).split("\n").some(l => /Visual Studio Code[^/]*\.app\/Contents\/MacOS\//.test(l) && !l.includes(".vscode-test"));
    if (open) throw new Error("Close your VS Code first: the test VS Code plus the model freeze the machine (or pass --allow-open-vscode).");
  }
  const todo = units.filter(u => !saved.get(u.channel + ":" + u.target)?.passed);
  log(units.length - todo.length + "/" + units.length, "unit(s) already passed for these sources", todo.length ? "| to run: " + todo.map(u => u.channel + ":" + u.target).join(", ") : "");
  try {
    for (const unit of flag("next") ? todo.slice(0, 1) : todo) {
      const sentBefore = sentCount();
      const {rows, lmCalls = []} = await unit.run();
      const sentNow = sentCount() - sentBefore;
      rows.push({id: "copilot-not-called", status: "ok", failure: sentNow ? sentNow + " Copilot call(s) without approval" : undefined},
        {id: "chat-model-not-called", status: "ok", failure: lmCalls.length ? lmCalls.length + " cloud chat model request(s)" : undefined});
      const failed = rows.filter(r => r.failure);
      log(unit.channel, unit.target, (rows.length - failed.length) + "/" + rows.length + " ok", failed.map(f => f.id + " (" + f.failure + ")").join(", "));
      const result = {sourceHash: hash.hash, channel: unit.channel, target: unit.target, passed: !failed.length, date: new Date().toISOString(), rows};
      writeFileSync(join(WORK, "runs-" + unit.channel + "-" + unit.target.replace(/\W+/g, "_") + ".json"), JSON.stringify(result, null, 1));
      // Saved without command output or paths (committable): ids, timings and failure reasons only.
      writeFileSync(partialFile(unit), JSON.stringify({...result, rows: rows.map(r => ({id: r.id, status: r.status, ms: r.ms, failure: r.failure}))}, null, 1) + "\n");
    }
  } finally { await fetch(ENDPOINT + "/api/generate", {method: "POST", body: JSON.stringify({model: MODEL, keep_alive: 0})}).catch(() => undefined); }

  const all = [...loadPartials(hash.hash).values()];
  const has = (channel, target) => all.some(u => u.channel === channel && u.target === target);
  const full = ALL_LANGS.every(l => has("terminal", l) && has("chat", l) && has("chat", l + " (el)")) &&
    all.some(u => u.channel === "terminal" && u.target.startsWith("project-")) && all.some(u => u.channel === "chat" && u.target.startsWith("project-"));
  const failures = all.flatMap(u => u.rows.filter(x => x.failure).map(x => ({channel: u.channel, target: u.target, id: x.id, failure: x.failure})));
  const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
  // The committed report has no project paths and no command output: only command ids, targets and failure reasons.
  const report = {version: pkg.version, sourceHash: hash.hash, dirty: hash.dirty, full, model: MODEL, date: new Date().toISOString(),
    passed: !failures.length && full && !hash.dirty,
    summary: all.map(u => ({channel: u.channel, target: u.target, ok: u.rows.filter(x => !x.failure).length, total: u.rows.length})), failures};
  writeFileSync(join(ROOT, "acceptance", "report.json"), JSON.stringify(report, null, 1) + "\n");
  log(failures.length ? failures.length + " failure(s)" : "all saved units passed", "| details:", WORK);
  if (!report.passed) log("report NOT valid for publishing:", [failures.length && "failures", !full && "units missing (" + (2 * ALL_LANGS.length + 3 - all.length) + "+)", hash.dirty && "uncommitted sources"].filter(Boolean).join(", "));
  process.exit(report.passed ? 0 : 1);
}

main().catch(e => { console.error(e); process.exit(2); });
