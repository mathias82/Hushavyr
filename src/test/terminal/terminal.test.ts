import {test} from "node:test";
import {strict as assert} from "node:assert";
import {execFile, spawn} from "node:child_process";
import {createServer, Server} from "node:http";
import {AddressInfo} from "node:net";
import {chmod, mkdir, mkdtemp, readFile, writeFile} from "node:fs/promises";
import {tmpdir} from "node:os";
import {basename, join} from "node:path";
import {chooseModel, COMMANDS, completeCommand, completeEscalationModel, cveDbHint, diffLines, mentionedFiles, movedLine, parseLine, replaceLines} from "../../terminal/helpers";
import {onPath, profileFile, shimPath, shimScript, writeShim} from "../../terminal/shim";
import {copilotArgs, resolveCopilot} from "../../terminal/copilot";
import {blockedMessage, HerdrReporter, HerdrRun} from "../../terminal/herdr";

const ROOT = join(__dirname, "..", "..", "..");
const REPL = join(ROOT, "dist", "terminal", "repl.js");
const GB = 1024 ** 3;

test("dependency scans without an offline CVE database point to /update-db", () => {
  assert.match(cveDbHint(["trivy: failed (0 vulnerabilities)", "osv-scanner: ok (0 additional vulnerabilities)"]) ?? "", /\/update-db/);
  assert.match(cveDbHint(["semgrep: 2 findings", "trivy: ok (0 vulnerabilities)", "osv-scanner: no offline database (0 additional vulnerabilities)"]) ?? "", /\/update-db/);
  assert.equal(cveDbHint(["trivy: ok (3 vulnerabilities)", "osv-scanner: ok (0 additional vulnerabilities)"]), undefined);
});

test("terminal lines: slash commands with aliases, chat text, and Tab completion", () => {
  assert.deepEqual(parseLine("  /fix 2 "), {command: "fix", rest: "2"});
  assert.deepEqual(parseLine("/quit"), {command: "exit", rest: ""});
  assert.deepEqual(parseLine(" exit "), {command: "exit", rest: ""});
  assert.deepEqual(parseLine("Quit"), {command: "exit", rest: ""});
  assert.deepEqual(parseLine("exit the loop early in OrderService"), {rest: "exit the loop early in OrderService"});
  assert.deepEqual(parseLine("/deps ./api"), {command: "dependencies", rest: "./api"});
  assert.deepEqual(parseLine("what does src/app.ts do?"), {rest: "what does src/app.ts do?"});
  assert.deepEqual(completeCommand("/se"), ["/security", "/secrets", "/setup"]);
  assert.deepEqual(completeCommand("hello /se"), []);
  assert.deepEqual(completeEscalationModel("/escalate model cl"), [["claude-sonnet-5.5", "claude-opus-5.5", "claude-haiku-5.5"], "cl"]);
  assert.equal(completeEscalationModel("/escalate on"), undefined);
});

test("terminal model: the configured one, else the machine's best if downloaded, else a downloaded code model", () => {
  assert.equal(chooseModel("codestral:22b", ["qwen2.5-coder:7b"], 32 * GB), "codestral:22b");
  assert.equal(chooseModel(undefined, ["qwen3-coder:30b"], 32 * GB), "qwen3-coder:30b");
  assert.equal(chooseModel(undefined, ["llama3:8b", "qwen2.5-coder:7b"], 32 * GB), "qwen2.5-coder:7b");
  assert.equal(chooseModel(undefined, [], 16 * GB), "qwen2.5-coder:7b");
});

test("terminal chat includes only mentioned files that exist; diffs and replacements keep line numbers and endings", () => {
  const files = new Set(["src/app.ts", "pom.xml"]);
  assert.deepEqual(mentionedFiles("compare src/app.ts with @pom.xml and missing.ts, then src/app.ts again", p => files.has(p)), ["src/app.ts", "pom.xml"]);
  assert.deepEqual(diffLines("a\nb\nc", "a\nB\nc", 10), [{kind: "-", line: 11, text: "b"}, {kind: "+", line: 11, text: "B"}]);
  assert.equal(replaceLines("one\r\ntwo\r\nthree\r\n", 1, 1, "2a\n2b"), "one\r\n2a\r\n2b\r\nthree\r\n");
});

test("global hushavyr launcher: per-platform location, PATH check, shell profile, and it never overwrites a foreign file", async () => {
  assert.equal(shimPath("darwin", "/Users/me", {}), "/Users/me/.local/bin/hushavyr");
  assert.match(shimPath("win32", "C:\\Users\\me", {LOCALAPPDATA: "C:\\Users\\me\\AppData\\Local"}), /WindowsApps[\\/]hushavyr\.cmd$/);
  assert.ok(onPath("/Users/me/.local/bin", "/usr/bin:/Users/me/.local/bin/", "darwin"));
  assert.ok(!onPath("/Users/me/.local/bin", "/usr/bin", "darwin"));
  assert.ok(onPath("C:\\Tools", "c:\\tools;C:\\Windows", "win32"));
  assert.equal(profileFile("/bin/zsh", "darwin", "/h"), "/h/.zshrc");
  assert.equal(profileFile("/bin/bash", "linux", "/h"), "/h/.bashrc");
  assert.match(shimScript("darwin", "/ext/it's", "/Apps/Code Helper"), /launcher='\/ext\/it'\\''s\/bin\/hushavyr'/);
  assert.match(shimScript("win32", "C:\\ext", "C:\\Code.exe"), /call "C:\\ext\\bin\\hushavyr\.cmd" %\*/);
  const dir = await mkdtemp(join(tmpdir(), "hushavyr-shim-"));
  const foreign = join(dir, "hushavyr");
  await writeFile(foreign, "#!/bin/sh\necho mine\n");
  assert.equal(await writeShim(foreign, shimScript("darwin", ROOT, process.execPath)), false);
  assert.equal(await readFile(foreign, "utf8"), "#!/bin/sh\necho mine\n");
});

test("the installed launcher runs the bundled terminal from any folder", {skip: process.platform === "win32"}, async () => {
  const dir = await mkdtemp(join(tmpdir(), "hushavyr-shim-"));
  const shim = join(dir, "bin", "hushavyr");
  assert.ok(await writeShim(shim, shimScript(process.platform, ROOT, process.execPath)));
  const version = (JSON.parse(await readFile(join(ROOT, "package.json"), "utf8")) as {version: string}).version;
  const stdout = await new Promise<string>((resolve, reject) => execFile(shim, ["--version"], {cwd: dir}, (error, out) => error ? reject(error) : resolve(out)));
  assert.equal(stdout.trim(), version);
});

/** A loopback stand-in for Ollama: one installed model, streamed chat answers and JSON fixes/edits built from the prompt. */
async function fakeOllama(partialFix = false): Promise<{server: Server; endpoint: string; prompts: string[]}> {
  const prompts: string[] = [];
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", chunk => { body += chunk; });
    req.on("end", () => {
      res.setHeader("Content-Type", "application/json");
      if (req.url === "/api/tags") return res.end(JSON.stringify({models: [{name: "fake-coder:1b"}]}));
      if (req.url === "/api/show") return res.end(JSON.stringify({model_info: {"general.architecture": "qwen2"}}));
      const request = JSON.parse(body || "{}") as {prompt: string; stream?: boolean};
      prompts.push(request.prompt);
      if (request.stream) return res.end(JSON.stringify({response: request.prompt.includes("are you sure") ? "I'm not sure without more context. " : "Local "}) + "\n" + JSON.stringify({response: "answer.", done: true}) + "\n");
      if (request.prompt.includes("You write the git commit message")) {
        return res.end(JSON.stringify({response: JSON.stringify({commit: "fix(books): use a parameterized query", title: "Use a parameterized query for book lookup",
          body: "## What\n- Bind the id parameter\n\n## Why\nNot stated in the diff.\n\n## Tests\nNo test changes in this diff."})}));
      }
      if (request.prompt.includes("skeptical second reviewer")) {
        const candidates = JSON.parse(request.prompt.slice(request.prompt.indexOf("UNTRUSTED CANDIDATES:\n") + 22)) as unknown[];
        return res.end(JSON.stringify({response: JSON.stringify({verdicts: candidates.map((_, index) => ({index, supported: true}))})}));
      }
      if (request.prompt.includes("Apply ONE minimal fix") && partialFix) {
        // Like qwen2.5-coder:14b on a multi-statement fix: only the changed statements, which cannot be placed safely.
        return res.end(JSON.stringify({response: JSON.stringify({replacement: "\n  const sql = \"SELECT * FROM books WHERE id = ?\";\n  const params = [id];\n  db.query(sql, params, (err, rows) => res.json(rows));\n"})}));
      }
      if (request.prompt.includes("Fix only this finding")) {
        const code = request.prompt.slice(request.prompt.indexOf("\n", request.prompt.indexOf("CODE ")) + 1);
        return res.end(JSON.stringify({response: JSON.stringify({content: code.replace('"SELECT * FROM books WHERE id = " + id,', '"SELECT * FROM books WHERE id = ?", [id],'), summary: ["Bound id"]})}));
      }
      if (request.prompt.includes("Apply ONE minimal fix")) {
        const excerpt = request.prompt.slice(request.prompt.indexOf("\n", request.prompt.indexOf("FILE ")) + 1).split("\n").map(l => l.replace(/^\d+: /, ""));
        const replacement = excerpt.join("\n").replace('"SELECT * FROM books WHERE id = " + id,', '"SELECT * FROM books WHERE id = ?", [id],');
        return res.end(JSON.stringify({response: JSON.stringify({replacement})}));
      }
      if (request.prompt.includes("Change the code below exactly")) {
        const code = request.prompt.slice(request.prompt.indexOf("\n", request.prompt.indexOf("CODE ")) + 1);
        const content = code.includes("const app") ? code.replace("const app", "// Books API\nconst app") : "// edited\n" + code.trimStart();
        return res.end(JSON.stringify({response: JSON.stringify({content, summary: ["Added a header comment"]})}));
      }
      return res.end(JSON.stringify({response: JSON.stringify({findings: []})}));
    });
  });
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  return {server, endpoint: "http://127.0.0.1:" + (server.address() as AddressInfo).port, prompts};
}

const BOOKS = 'const express = require("express");\nconst app = express();\napp.get("/books", (req, res) => {\n  const id = req.query.id;\n' +
  '  db.query("SELECT * FROM books WHERE id = " + id, (err, rows) => res.json(rows));\n});\n';

function session(cwd: string, endpoint: string, input: string[], env: Record<string, string> = {}): Promise<string> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [REPL], {cwd, env: {...process.env, NO_COLOR: "1", HUSHAVYR_OLLAMA_ENDPOINT: endpoint, HUSHAVYR_MODEL: "fake-coder:1b", HUSHAVYR_CONFIG_DIR: join(cwd, ".config"), ...env}});
    let output = "";
    child.stdout.on("data", chunk => { output += chunk; });
    child.stderr.on("data", chunk => { output += chunk; });
    child.on("error", reject);
    child.on("exit", () => resolve(output));
    child.stdin.end(input.join("\n") + "\n");
  });
}

test("hushavyr session: chat with a mentioned file, scan, fix behind an approved diff, undo, decline, edit and explain", async () => {
  const {server, endpoint, prompts} = await fakeOllama();
  try {
    const dir = await mkdtemp(join(tmpdir(), "hushavyr-repl-"));
    const file = join(dir, "books.js");
    await writeFile(file, BOOKS);
    const output = await session(dir, endpoint, ["what does books.js do?", "/security", "/fix 2", "y", "/undo", "/fix 2", "n", "/edit books.js add a header comment", "y", "/explain 1", "/review books.js", "/model", "/exit"]);
    assert.match(output, /Model: {2}fake-coder:1b \(ready\)/);
    assert.match(output, /Including books\.js[\s\S]*Local answer\./);
    assert.ok(prompts[0].includes("SELECT * FROM books"), "chat prompt carries the mentioned file");
    assert.match(output, /\[2\] HIGH {3}books\.js:5 {2}SQL injection/);
    assert.match(output, /- {4}5 │ {3}db\.query\("SELECT \* FROM books WHERE id = " \+ id,[\s\S]*\+ {4}5 │ {3}db\.query\("SELECT \* FROM books WHERE id = \?", \[id\],/);
    assert.match(output, /Apply this fix\? \[y\/N\] y\nApplied to books\.js\./);
    assert.match(output, /Restored books\.js\./);
    assert.match(output, /Apply this fix\? \[y\/N\] n\nDiscarded\. books\.js is unchanged\./);
    assert.match(output, /• Added a header comment[\s\S]*Applied to books\.js\./);
    assert.equal(await readFile(file, "utf8"), BOOKS.replace("const app", "// Books API\nconst app"));
    assert.ok(prompts.some(p => p.includes("A deterministic security scanner reported this finding")), "/explain N explains the finding");
    assert.match(output, /Reviewing books\.js with fake-coder:1b[\s\S]*\[1\] HIGH {3}books\.js:\d+ {2}Local rule: SQL [\s\S]*Fix: /);
    assert.match(output, /Current model: fake-coder:1b\nInstalled: fake-coder:1b/);
  } finally { server.close(); }
});

test("finding lines follow a change above them; findings in the rewritten lines have no line", () => {
  const before = "a\nb\nc\nd\ne", after = "a\nB1\nB2\nc\nd\ne";
  assert.deepEqual([1, 2, 3, 4, 5].map(l => movedLine(before, after, l)), [1, undefined, 4, 5, 6]);
  assert.equal(movedLine(before, before, 3), 3);
});

test("/fix rewrites the enclosing function when the few-line fix does not fit", async () => {
  const {server, endpoint, prompts} = await fakeOllama(true);
  try {
    const dir = await mkdtemp(join(tmpdir(), "hushavyr-repl-"));
    const file = join(dir, "books.js");
    const source = 'const express = require("express");\nconst app = express();\nfunction findBook(req, res) {\n  const id = req.query.id;\n' +
      '  db.query("SELECT * FROM books WHERE id = " + id, (err, rows) => res.json(rows));\n}\napp.get("/books", findBook);\n';
    await writeFile(file, source);
    const output = await session(dir, endpoint, ["/security", "/fix 1", "y", "/fix 1", "/undo", "/fix 1", "n", "/exit"]);
    assert.match(output, /The code of finding 1 changed after the scan[\s\S]*Restored books\.js\.[\s\S]*Apply this fix\? \[y\/N\] n/);
    assert.ok(prompts.some(p => p.includes("Fix only this finding at file line 5")), output);
    assert.match(output, /- {4}5 │ {3}db\.query\("SELECT \* FROM books WHERE id = " \+ id,[\s\S]*\+ {4}5 │ {3}db\.query\("SELECT \* FROM books WHERE id = \?", \[id\],/);
    assert.equal(await readFile(file, "utf8"), source);
  } finally { server.close(); }
});

test("hushavyr without Ollama: scans still work and AI commands say how to set up, with no file change", async () => {
  const dir = await mkdtemp(join(tmpdir(), "hushavyr-repl-"));
  await writeFile(join(dir, "books.js"), BOOKS);
  const output = await session(dir, "http://127.0.0.1:9", ["/secrets", "/security", "/fix 1", "hello", "/nope"]);
  assert.match(output, /Ollama is not running: type \/setup/);
  assert.match(output, /No findings\./);
  assert.match(output, /SQL injection/);
  assert.match(output, /Error: Ollama is not running\. Type \/setup/);
  assert.match(output, /Unknown command \/nope/);
  assert.equal(await readFile(join(dir, "books.js"), "utf8"), BOOKS);
});

test("hushavyr turn markers for the acceptance driver appear only with HUSHAVYR_PROTOCOL=1", async () => {
  const dir = await mkdtemp(join(tmpdir(), "hushavyr-repl-"));
  const marked = await session(dir, "http://127.0.0.1:9", ["/help"], {HUSHAVYR_PROTOCOL: "1"});
  assert.match(marked, /^@@hushavyr:ready$/m);
  assert.match(marked, /\/review/);
  assert.doesNotMatch(await session(dir, "http://127.0.0.1:9", ["/help"]), /@@hushavyr/);
});

test("hushavyr /update-db: auto on is saved, and missing scanners are reported instead of failing", async () => {
  const dir = await mkdtemp(join(tmpdir(), "hushavyr-repl-"));
  const output = await session(dir, "http://127.0.0.1:9", ["/update-db auto on", "/update-db"], {PATH: join(dir, "no-tools")});
  assert.match(output, /CVE databases will update before \/scan and \/dependencies/);
  assert.equal((JSON.parse(await readFile(join(dir, ".config", "config.json"), "utf8")) as {autoUpdateVulnDb?: boolean}).autoUpdateVulnDb, true);
  assert.match(output, /Neither Trivy nor OSV-Scanner is installed: type \/setup\./);
});

test("hushavyr: /review of a folder or 'all' scans it, the folder's own name means this folder, and chat knows the folder and commands", async () => {
  const {server, endpoint, prompts} = await fakeOllama();
  try {
    const dir = await mkdtemp(join(tmpdir(), "hushavyr-repl-"));
    await writeFile(join(dir, "books.js"), BOOKS);
    const output = await session(dir, endpoint, ["/review all", "/security " + basename(dir), "review the folder for bugs"]);
    assert.match(output, /for a whole folder this runs \/scan[\s\S]*SQL injection/);
    assert.doesNotMatch(output, /is not a (?:file|folder)/);
    assert.ok(prompts.some(p => p.includes(JSON.stringify(basename(dir))) && p.includes("Whole folder for bugs and security issues: /scan")), "chat prompt names the folder and the commands");
  } finally { server.close(); }
});

const ORDERS = "package shop;\n\npublic class OrderService {\n  public double total(double price, int qty) {\n    return price * qty;\n  }\n\n" +
  "  public void place(String email) {\n    System.out.println(email);\n  }\n}\n";

test("hushavyr finds code by name with typos, edits only that method, describes only the folder it runs in, and asks once about meaning search", async () => {
  const {server, endpoint, prompts} = await fakeOllama();
  try {
    const parent = await mkdtemp(join(tmpdir(), "hushavyr-repl-"));
    const dir = join(parent, "shop");
    await mkdir(join(dir, "src", "shop"), {recursive: true});
    await writeFile(join(parent, "Outside.java"), "class OutsideSecret { void leak() {} }\n");
    await writeFile(join(dir, "README.md"), "# Shop\nOrders and confirmation mails.\n");
    await writeFile(join(dir, "src", "shop", "OrderService.java"), ORDERS);
    const output = await session(dir, endpoint, ["describe the project", "/find order servce", "where is the confirmation mail written?", "n",
      "/find OutsideSecret", "where else do we mail?", "/edit OrderServce.place add a header comment", "y", "exit"]);
    assert.ok(prompts.some(p => p.includes("PROJECT OVERVIEW") && p.includes("Orders and confirmation mails") && p.includes("OrderService")), "overview reaches the model");
    assert.ok(!prompts.some(p => p.includes("void leak()") || p.includes("Outside.java")), "nothing outside the start folder is read");
    assert.match(output, /\[1\] OrderService {2}src\/shop\/OrderService\.java:3-11/);
    assert.doesNotMatch(output, /\] OutsideSecret/);
    assert.match(output, /Using OrderService\.place\(\) {2}src\/shop\/OrderService\.java:8-10/);
    assert.equal(await readFile(join(dir, "src", "shop", "OrderService.java"), "utf8"), ORDERS.replace("  public void place", "  // edited\n  public void place"));
    assert.equal(output.match(/Search your code by meaning\?/g)?.length, 1);
    assert.equal((JSON.parse(await readFile(join(dir, ".config", "config.json"), "utf8")) as {searchByMeaning?: boolean}).searchByMeaning, false);
  } finally { server.close(); }
});

test("hushavyr /dismiss hides a finding for the team, also in later scans", async () => {
  const dir = await mkdtemp(join(tmpdir(), "hushavyr-repl-"));
  await mkdir(join(dir, ".git"));
  await writeFile(join(dir, "books.js"), BOOKS);
  const output = await session(dir, "http://127.0.0.1:9", ["/security", "/dismiss 2 test fixture", "/security"]);
  assert.match(output, /Dismissed: SQL injection/);
  const saved = JSON.parse(await readFile(join(dir, ".hushavyr", "dismissed.json"), "utf8")) as {dismissed: {path: string; reason: string}[]};
  assert.deepEqual(saved.dismissed.map(d => [d.path, d.reason]), [["books.js", "test fixture"]]);
  const after = output.slice(output.lastIndexOf("Security scan"));
  assert.match(after, /\d finding\(s\) hidden: dismissed by the team/);
  assert.doesNotMatch(after, /SQL injection/);
});

test("hushavyr /escalate is off by default, shows the exact pseudonymized text and sends it only after approval; /pr and /prove refuse safely", async () => {
  const dir = await mkdtemp(join(tmpdir(), "hushavyr-repl-"));
  await writeFile(join(dir, "books.js"), BOOKS);
  const fake = join(dir, "fake-copilot.js"), sent = join(dir, "sent.txt");
  await writeFile(fake, "require('fs').writeFileSync(" + JSON.stringify(sent) + ", process.argv[3]); console.log('Use a parameterized query.');\n");
  const output = await session(dir, "http://127.0.0.1:9", ["/escalate books.js:5", "/escalate on", "/escalate books.js:3-5 is this safe?", "n",
    "/escalate books.js:3-5 is this safe?", "y", "/pr", "/prove books.js returns all books", "/escalate off"], {HUSHAVYR_COPILOT: fake});
  assert.match(output, /Nothing was sent: cloud escalation is off/);
  assert.match(output, /Exact text to send to GitHub Copilot[\s\S]*id5\.query\("s2" \+ id4[\s\S]*Send exactly this text\? \[y\/N\] n\nNothing was sent/);
  assert.match(output, /Cloud answer[\s\S]*Use a parameterized query\./);
  const payload = await readFile(sent, "utf8");
  assert.ok(payload.includes("is this safe?") && !payload.includes("const express") && !payload.includes("SELECT"), "only the approved lines are sent, pseudonymized");
  assert.match(output, /not a git repository\. Nothing was pushed\./);
  assert.match(output, /No project file/);
  assert.match(output, /Cloud escalation is off\./);
  assert.equal(await readFile(join(dir, "books.js"), "utf8"), BOOKS);
});

test("hushavyr /escalate model passes --model to the Copilot CLI and rejects ids that look like flags", async () => {
  const dir = await mkdtemp(join(tmpdir(), "hushavyr-repl-"));
  await writeFile(join(dir, "books.js"), BOOKS);
  const fake = join(dir, "fake-copilot.js"), sent = join(dir, "args.json");
  await writeFile(fake, "require('fs').writeFileSync(" + JSON.stringify(sent) + ", JSON.stringify(process.argv.slice(2))); console.log('ok');\n");
  const output = await session(dir, "http://127.0.0.1:9", ["/escalate model", "/escalate model --evil", "/escalate model claude-sonnet-5.5", "/escalate on",
    "/escalate books.js:3-5 is this safe?", "y", "/escalate model default"], {HUSHAVYR_COPILOT: fake});
  assert.match(output, /Copilot CLI default/);
  assert.match(output, /"--evil" is not a model id/);
  assert.match(output, /Exact text to send to GitHub Copilot \(Copilot CLI, claude-sonnet-5\.5\)/);
  const args = JSON.parse(await readFile(sent, "utf8")) as string[];
  assert.equal(args[args.indexOf("--model") + 1], "claude-sonnet-5.5");
  assert.ok(!copilotArgs("p", "--evil").includes("--model"));
});

test("Copilot CLI runs without a shell: winget copilot.exe directly, the npm .cmd shim through its JavaScript entry, never a .cmd", () => {
  const files = new Set(["C:\\winget\\copilot.exe", "C:\\npm\\copilot.cmd", "C:\\npm\\node_modules\\@github\\copilot\\npm-loader.js"].map(f => f.replace(/\\/g, "/")));
  const exists = (f: string) => files.has(f.replace(/\\/g, "/"));
  assert.equal(resolveCopilot(undefined, "win32", "C:/winget;C:/npm", exists, "node")?.file.replace(/\\/g, "/"), "C:/winget/copilot.exe");
  const npm = resolveCopilot(undefined, "win32", "C:/npm", exists, "node");
  assert.equal(npm?.file, "node");
  assert.equal(npm?.args[0].replace(/\\/g, "/"), "C:/npm/node_modules/@github/copilot/npm-loader.js");
  assert.equal(resolveCopilot(undefined, "win32", "C:/empty", exists, "node"), undefined);
  assert.equal(resolveCopilot("C:/x/copilot.cmd", "win32", "", exists, "node"), undefined);
  assert.deepEqual(resolveCopilot(undefined, "darwin", "/usr/bin", exists, "node"), {file: "copilot", args: []});
});

test("hushavyr offers /escalate only when the local model is unsure, asks first, and /escalate suggest off stops it", async () => {
  const {server, endpoint} = await fakeOllama();
  try {
    const dir = await mkdtemp(join(tmpdir(), "hushavyr-repl-"));
    await writeFile(join(dir, "books.js"), BOOKS);
    const fake = join(dir, "fake-copilot.js"), sent = join(dir, "sent.txt");
    await writeFile(fake, "require('fs').writeFileSync(" + JSON.stringify(sent) + ", process.argv[3]); console.log('Copilot says hi.');\n");
    const output = await session(dir, endpoint, ["what does books.js do?", "are you sure?", "are you sure about books.js?", "n", "are you sure about books.js?", "y", "y",
      "/escalate suggest off", "are you sure about books.js?"], {HUSHAVYR_COPILOT: fake});
    const [first, ...rest] = output.split("The local model may be wrong here");
    assert.doesNotMatch(first, /Turn on \/escalate/, "a confident answer offers nothing");
    assert.equal(rest.length, 2, "suggested twice: not without a file, not after suggest off");
    assert.match(rest[0], /you doubted the previous answer[\s\S]*Turn on \/escalate and ask GitHub Copilot about books\.js:1-\d+\? .*\[y\/N\] n/);
    assert.match(rest[1], /Exact text to send to GitHub Copilot[\s\S]*Send exactly this text\? \[y\/N\] y[\s\S]*Copilot says hi\.[\s\S]*No more \/escalate suggestions\./);
    assert.ok(!(await readFile(sent, "utf8")).includes("SELECT"), "sent pseudonymized");
    const config = JSON.parse(await readFile(join(dir, ".config", "config.json"), "utf8")) as {cloudEscalation?: boolean; suggestEscalation?: boolean};
    assert.deepEqual([config.cloudEscalation, config.suggestEscalation], [true, false]);
  } finally { server.close(); }
});

test("hushavyr /pr without a title: the local model writes the commit message and PR text from the diff; edit and cancel commit nothing, y commits with it", async () => {
  const dir = await mkdtemp(join(tmpdir(), "hushavyr-pr-"));
  const git = (...args: string[]) => new Promise<string>((resolve, reject) => execFile("git", args, {cwd: dir}, (error, out) => error ? reject(error) : resolve(out)));
  await git("init", "-q", "-b", "main");
  await git("config", "user.email", "t@example.com");
  await git("config", "user.name", "T");
  await writeFile(join(dir, "books.js"), BOOKS);
  await writeFile(join(dir, "OrderService.java"), "class OrderService {\n  OrderService() {}\n  OrderService(int n) {}\n  void place() {}\n}\n");
  await git("add", "-A");
  await git("commit", "-qm", "init");
  await git("init", "-q", "--bare", join(dir, "..", "origin-" + dir.split(/[\\/]/).pop() + ".git"));
  await git("remote", "add", "origin", join(dir, "..", "origin-" + dir.split(/[\\/]/).pop() + ".git"));
  await writeFile(join(dir, "books.js"), BOOKS.replace('" + id,', '?", [id],'));
  const {server, endpoint, prompts} = await fakeOllama();
  try {
    const output = await session(dir, endpoint, ["/pr", "/explain OrderService", "/pr", "e", "fix(api): bind the book id", "", "n", "/pr", "y"], {GH_PROMPT_DISABLED: "1", HUSHAVYR_CONFIG_DIR: join(tmpdir(), "hushavyr-pr-cfg-" + Date.now())});
    const prompt = prompts.find(p => p.includes("You write the git commit message")) ?? "";
    assert.match(prompt, /\+\s+db\.query\("SELECT \* FROM books WHERE id = \?", \[id\]/, "the diff is in the local prompt");
    assert.match(output, /Commit: fix\(books\): use a parameterized query\nTitle:  Use a parameterized query for book lookup\n## What/);
    assert.match(output, /Commit: fix\(api\): bind the book id\nTitle:  Use a parameterized query for book lookup/);
    assert.match(output, /\(not answered: \/explain runs next\)\nCancelled\. Nothing was committed or pushed\.\nUsing OrderService  OrderService\.java:1-5/, "a command typed at a prompt runs; a class wins over its own constructors");
    assert.doesNotMatch(output, /Which one\?/);
    assert.equal((await git("log", "--all", "--format=%s")).trim().split("\n").length, 2, "one commit after y, none after cancel");
    assert.equal((await git("log", "-1", "--format=%s")).trim(), "fix(books): use a parameterized query");
    assert.match(output, /Pushed branch hushavyr\/use-a-parameterized-query-for-book-|Pull request opened/);
  } finally { server.close(); }
});

test("hushavyr /commit makes the first commit of a new repository with the local model's message and pushes nothing", async () => {
  const dir = await mkdtemp(join(tmpdir(), "hushavyr-commit-"));
  const git = (...args: string[]) => new Promise<string>((resolve, reject) => execFile("git", args, {cwd: dir}, (error, out) => error ? reject(error) : resolve(out)));
  await git("init", "-q", "-b", "main");
  await git("config", "user.email", "t@example.com");
  await git("config", "user.name", "T");
  await writeFile(join(dir, "books.js"), BOOKS);
  const {server, endpoint} = await fakeOllama();
  try {
    const output = await session(dir, endpoint, ["/pr", "/commit", "n", "kane commit", "y"], {HUSHAVYR_CONFIG_DIR: join(tmpdir(), "hushavyr-commit-cfg-" + Date.now())});
    assert.match(output, /No `origin` remote is configured/);
    assert.match(output, /Cancelled\. Nothing was committed\./);
    assert.match(output, /Committed on main: fix\(books\): use a parameterized query/);
    assert.equal((await git("log", "--format=%s")).trim(), "fix(books): use a parameterized query");
  } finally { server.close(); }
});

test("hushavyr /pr in a new repository pushes an empty base and opens the pull request from a new branch; /commit, /push, /gitcommits and /branch", async () => {
  const dir = await mkdtemp(join(tmpdir(), "hushavyr-push-"));
  const origin = dir + "-origin.git";
  const git = (...args: string[]) => new Promise<string>((resolve, reject) => execFile("git", args, {cwd: dir}, (error, out) => error ? reject(error) : resolve(out)));
  const remoteLog = async (ref: string) => (await git("--git-dir=" + origin, "log", ref, "--format=%s")).trim().split("\n");
  await git("init", "-q", "-b", "main");
  await git("config", "user.email", "t@example.com");
  await git("config", "user.name", "T");
  await git("init", "-q", "--bare", origin);
  await git("remote", "add", "origin", origin);
  await writeFile(join(dir, "books.js"), BOOKS);
  const {server, endpoint} = await fakeOllama();
  const env = () => ({GH_PROMPT_DISABLED: "1", HUSHAVYR_CONFIG_DIR: join(tmpdir(), "hushavyr-push-cfg-" + Date.now() + Math.random())});
  try {
    const first = await session(dir, endpoint, ["/pr", "y", "/gitcommits", "/push"], env());
    assert.match(first, /no commits yet: \/pr first pushes an empty "Initial commit" to main as the base branch/);
    assert.match(first, /Pushed branch hushavyr\/use-a-parameterized-query-for-book-|Pull request opened/);
    assert.deepEqual(await remoteLog("main"), ["Initial commit"], "main only has the empty base");
    const branch = (await git("branch", "--show-current")).trim();
    assert.match(branch, /^hushavyr\//);
    assert.deepEqual(await remoteLog(branch), ["fix(books): use a parameterized query", "Initial commit"]);
    assert.match(first, new RegExp("Commits on " + branch + " not on origin/main \\(1\\):\\n\\w+  \\d{4}-\\d\\d-\\d\\d \\d\\d:\\d\\d  T  fix\\(books\\): use a parameterized query"));

    await writeFile(join(dir, "books.js"), BOOKS.replace('" + id,', '?", [id],'));
    assert.match(first, /Nothing to push: hushavyr\/[^\n]* is up to date with origin\./);
    const second = await session(dir, endpoint, ["/branches", "/help branch", "/help nope", "/branch feature/x", "n", "/branch feature/x", "y", "/push", "/commit docs: second", "y", "/push", "y", "/branch main", "/branch bad..name"], env());
    assert.match(second, /Branches:\n {2}hushavyr\/[^\n]*\n {2}main|Branches:\n\* hushavyr\/[^\n]*\n {2}main/);
    assert.match(second, /Cancelled\. Still on the same branch\./);
    assert.match(second, /\/branch\n  \/branch \[name\][^\n]*\n      \/branch  list branches\n      \/branch feature\/login  switch, or create it \(asks first\)/, "/help <command> shows one command with its options");
    assert.match(second, /No command \/nope\. All commands:\nCommands\n[\s\S]*\/review diff  only the methods you changed[\s\S]*\/branches/);
    assert.match(second, /Created and switched to feature\/x\. Uncommitted changes came along\./);
    assert.match(second, /1 changed file is not committed and will not be pushed/);
    assert.match(second, /Committed on feature\/x: docs: second/);
    assert.match(second, /No new commits: pushing creates feature\/x on origin\.[\s\S]*Commits to push \(1, branch feature\/x\):\n\w+  docs: second\nPush feature\/x to origin\? \[y\/N\] y\nPushed feature\/x to origin\./);
    assert.match(second, /Switched to main\./);
    assert.match(second, /Invalid branch name: bad\.\.name/);
    assert.equal((await remoteLog("feature/x"))[0], "docs: second");
    assert.equal((await git("branch", "--show-current")).trim(), "main");
  } finally { server.close(); }
});

test("hushavyr /review diff sends only the changed methods (real line numbers) and new files whole; no changes sends nothing", async () => {
  const dir = await mkdtemp(join(tmpdir(), "hushavyr-diff-"));
  const git = (...args: string[]) => new Promise<string>((resolve, reject) => execFile("git", args, {cwd: dir}, (error, out) => error ? reject(error) : resolve(out)));
  await git("init", "-q", "-b", "main");
  await git("config", "user.email", "t@example.com");
  await git("config", "user.name", "T");
  const method = (name: string, body: string) => ["  int " + name + "(int a) {", ...Array.from({length: 8}, (_, i) => "    a += " + i + "; // " + name), "    " + body, "    return a;", "  }", ""];
  const original = ["class Calc {", ...method("first", "a *= 2;"), ...method("second", "a *= 3;"), ...method("third", "a *= 4;"), "}", ""].join("\n");
  await writeFile(join(dir, "Calc.java"), original);
  await git("add", "-A");
  await git("commit", "-qm", "init");
  const {server, endpoint, prompts} = await fakeOllama();
  try {
    const clean = await session(dir, endpoint, ["/review diff"], {HUSHAVYR_CONFIG_DIR: join(tmpdir(), "hushavyr-diff-cfg-" + Date.now())});
    assert.match(clean, /No uncommitted code changes/);
    assert.equal(prompts.length, 0, "nothing reaches the model without changes");
    await writeFile(join(dir, "Calc.java"), original.replace("a *= 3;", "a /= 0;"));
    await writeFile(join(dir, "Extra.java"), "class Extra {\n  int one() { return 1; }\n}\n");
    const output = await session(dir, endpoint, ["/review diff"], {HUSHAVYR_CONFIG_DIR: join(tmpdir(), "hushavyr-diff-cfg2-" + Date.now())});
    const review = prompts.filter(p => p.includes('SOURCE "Calc.java"'));
    assert.ok(review.length, "Calc.java was reviewed");
    assert.match(review[0], /\n15:   int second\(int a\) \{/, "the changed method keeps its real line numbers");
    assert.match(review[0], /a \/= 0;/);
    assert.doesNotMatch(review[0], /\/\/ first|\/\/ third/, "unchanged methods are not sent");
    assert.ok(prompts.some(p => p.includes('SOURCE "Extra.java"') && p.includes("1: class Extra {")), "a new file is reviewed whole");
    assert.match(output, /Reviewing Calc\.java \(15-26\)/);
    assert.match(output, /Reviewed \d+ changed line\(s\) of \d+ in 2 file\(s\) in \d+s\. Nothing left this machine\./);
  } finally { server.close(); }
});

test("every slash command exists in both the terminal and the VS Code chat", async () => {
  const pkg = JSON.parse(await readFile(join(__dirname, "..", "..", "..", "package.json"), "utf8"));
  const chat = new Set<string>(pkg.contributes.chatParticipants.flatMap((p: {commands: {name: string}[]}) => p.commands.map(c => c.name)));
  const terminal = new Set<string>(COMMANDS.map(c => c.name));
  // Terminal-only: leaving and clearing the prompt. Chat-only: /auto (plain text in the terminal).
  assert.deepEqual([...terminal].filter(n => !chat.has(n) && !["exit", "clear"].includes(n)), []);
  assert.deepEqual([...chat].filter(n => !terminal.has(n) && n !== "auto"), []);
});

test("hushavyr /scan-changed shows findings only in changed files; /review-changes and /scan-changed without changes do nothing", async () => {
  const dir = await mkdtemp(join(tmpdir(), "hushavyr-changed-"));
  const git = (...args: string[]) => new Promise<string>((resolve, reject) => execFile("git", args, {cwd: dir}, (error, out) => error ? reject(error) : resolve(out)));
  await git("init", "-q", "-b", "main");
  await git("config", "user.email", "t@example.com");
  await git("config", "user.name", "T");
  await writeFile(join(dir, "old.js"), BOOKS);
  await git("add", "-A");
  await git("commit", "-qm", "init");
  const env = () => ({HUSHAVYR_CONFIG_DIR: join(tmpdir(), "hushavyr-changed-cfg-" + Date.now())});
  const clean = await session(dir, "http://127.0.0.1:1", ["/scan-changed", "/review-changes"], env());
  assert.match(clean, /Nothing to scan/);
  assert.match(clean, /No uncommitted code changes/);
  await writeFile(join(dir, "new.js"), BOOKS);
  const output = await session(dir, "http://127.0.0.1:1", ["/scan-changed"], env());
  assert.match(output, /new\.js:5 {2}SQL injection/);
  assert.doesNotMatch(output, /old\.js:\d/);
});

test("hushavyr /test runs the project's tests only after y, says when there is no test setup; /improve needs a target", async () => {
  const dir = await mkdtemp(join(tmpdir(), "hushavyr-test-"));
  const none = await session(dir, "http://127.0.0.1:1", ["/test", "/improve"]);
  assert.match(none, /No test setup found/);
  assert.match(none, /Name what to improve, for example: \/improve/);
  await writeFile(join(dir, "package.json"), JSON.stringify({scripts: {test: "node -e \"require('fs').writeFileSync('ran', '')\""}}));
  const declined = await session(dir, "http://127.0.0.1:1", ["/test", "n"]);
  assert.doesNotMatch(declined, /Running npm test/);
  await assert.rejects(readFile(join(dir, "ran")));
  const ran = await session(dir, "http://127.0.0.1:1", ["/test", "y"]);
  assert.match(ran, /Running npm test[\s\S]*passed/);
  await readFile(join(dir, "ran"));
});

test("hushavyr: a mistyped command asks what was meant, and /explain of the project or a folder reads the project overview", async () => {
  const {server, endpoint, prompts} = await fakeOllama();
  try {
    const dir = await mkdtemp(join(tmpdir(), "hushavyr-repl-"));
    await mkdir(join(dir, "lib"));
    await writeFile(join(dir, "README.md"), "# Bookshop\nSells books.\n");
    await writeFile(join(dir, "lib", "books.js"), BOOKS);
    await mkdir(join(dir, "scripts"));
    await writeFile(join(dir, "scripts", "verify-context.sh"), "#!/bin/sh\necho ok\n");
    const output = await session(dir, endpoint, ["/exlain the project", "y", "/explain lib", "secrest", "y", "/nope", "/explain books.js", "/explain bokos.js", "y", "/explain verfy-context", "n", "/exit"]);
    assert.match(output, /\nUsing lib\/books\.js\n[\s\S]*Did you mean lib\/books\.js\? \[Y\/n\] y\nUsing lib\/books\.js/);
    assert.match(output, /Did you mean scripts\/verify-context\.sh\? \[Y\/n\] n\n(?!Using)/);
    assert.ok(prompts.some(p => p.includes("lib/books.js") && p.includes("SELECT * FROM books")), "the file found by name is the context");
    assert.match(output, /Unknown command \/exlain\. Did you mean \/explain\? \[Y\/n\] y/);
    assert.match(output, /Reading the overview of [^\n]+ \(README/);
    assert.ok(prompts.some(p => p.includes("PROJECT OVERVIEW") && p.includes("Sells books.")), "the project overview is the context");
    assert.match(output, /Reading the overview of lib /);
    assert.match(output, /Did you mean \/secrets\? \[Y\/n\] y[\s\S]*Looking for hardcoded secrets/);
    assert.match(output, /Unknown command \/nope\. Type \/help/);
    assert.doesNotMatch(output, /Nothing in .* matches/);
  } finally { server.close(); }
});

test("dependencies with no manifest say there is nothing to check", async () => {
  const {auditDependenciesWithOsv} = await import("../../scan/codeScanners");
  const dir = await mkdtemp(join(tmpdir(), "hushavyr-nodeps-"));
  const {totals} = await auditDependenciesWithOsv(dir);
  assert.deepEqual(totals, ["dependencies: nothing to check (No supported dependency manifest found)"]);
});

test("tab completion offers files and folders for the last word, skipping build and dependency folders", async () => {
  const {completePath} = await import("../../terminal/pathComplete");
  const dir = await mkdtemp(join(tmpdir(), "hushavyr-tab-"));
  await mkdir(join(dir, "src"));
  await mkdir(join(dir, "node_modules"));
  await writeFile(join(dir, "src", "app.ts"), "");
  await writeFile(join(dir, "src", "api.ts"), "");
  assert.deepEqual(completePath("/improve s", dir), [["src/"], "s"]);
  assert.deepEqual(completePath("/improve src/ap", dir), [["src/api.ts", "src/app.ts"], "src/ap"]);
  assert.deepEqual(completePath("/improve n", dir), [[], "n"]);
});

test("a message that names a folder (.ai-context/*, docs/, @src) includes it; plain words do not", async () => {
  const {mentionedFolders} = await import("../../terminal/helpers");
  const dirs = new Set([".ai-context", "docs", "src"]);
  const isDir = (p: string) => dirs.has(p);
  assert.deepEqual(mentionedFolders("use .ai-context/* to read architecture", isDir), [".ai-context"]);
  assert.deepEqual(mentionedFolders("read docs/ and @src.", isDir), ["docs", "src"]);
  assert.deepEqual(mentionedFolders("what is in src today", isDir), []);
});

test("hushavyr: a folder that does not exist is reported, a folder named in /improve without source files is reported, and a mentioned folder is sent to the model", async () => {
  const {server, endpoint, prompts} = await fakeOllama();
  try {
    const dir = await mkdtemp(join(tmpdir(), "hushavyr-repl-"));
    await mkdir(join(dir, "notes"));
    await writeFile(join(dir, "notes", "arch.md"), "ARCH-MARKER layered design\n");
    const output = await session(dir, endpoint, ["/improve src/", "/improve notes", "what is the design? use notes/*"]);
    assert.match(output, /src\/ does not exist/);
    assert.match(output, /No source files below notes/);
    assert.match(output, /Including notes\/arch\.md/);
    assert.ok(prompts.some(p => p.includes("ARCH-MARKER")), "chat prompt carries the folder's files");
  } finally { server.close(); }
});

/** Like session(), but types each line after a pause, the way a person does, so every state change is reported. */
function slowSession(cwd: string, input: string[], env: Record<string, string>): Promise<string> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [REPL], {cwd, env: {...process.env, NO_COLOR: "1", HUSHAVYR_OLLAMA_ENDPOINT: "http://127.0.0.1:9", HUSHAVYR_MODEL: "fake-coder:1b", HUSHAVYR_CONFIG_DIR: join(cwd, ".config"), ...env}});
    let output = "";
    child.stdout.on("data", chunk => { output += chunk; });
    child.stderr.on("data", chunk => { output += chunk; });
    child.on("error", reject);
    child.on("exit", () => resolve(output));
    void (async () => {
      for (const line of input) { await new Promise(r => setTimeout(r, 700)); child.stdin.write(line + "\n"); }
      await new Promise(r => setTimeout(r, 700));
      child.stdin.end();
    })();
  });
}

const HERDR_ENV = {HERDR_ENV: "1", HERDR_PANE_ID: "p1", HERDR_BIN_PATH: "/opt/herdr"};
const tick = () => new Promise<void>(resolve => setImmediate(resolve));

test("Herdr reporting does nothing outside Herdr, when incomplete, or when opted out", async () => {
  for (const env of [{}, {HERDR_ENV: "1"}, {HERDR_ENV: "1", HERDR_PANE_ID: "p1"}, {...HERDR_ENV, HERDR_ENV: "0"}, {...HERDR_ENV, HUSHAVYR_HERDR: "off"}]) {
    const calls: string[][] = [];
    const reporter = new HerdrReporter(env, async (_bin, args) => { calls.push(args); });
    reporter.state("working");
    reporter.state("blocked", "x");
    await reporter.release();
    assert.equal(reporter.enabled, false);
    assert.deepEqual(calls, []);
  }
});

test("Herdr reports use the documented CLI, increasing seq, a fixed source, and release once", async () => {
  const calls: {bin: string; args: string[]}[] = [];
  const run: HerdrRun = async (bin, args) => { calls.push({bin, args}); };
  const reporter = new HerdrReporter(HERDR_ENV, run, () => 1000);
  reporter.state("idle");
  await tick();
  reporter.state("idle");
  reporter.state("working");
  await tick();
  reporter.state("blocked", "Hushavyr needs your answer");
  await tick();
  await reporter.release();
  await reporter.release();
  reporter.state("idle");
  await tick();
  assert.ok(calls.every(c => c.bin === "/opt/herdr" && c.args[0] === "pane"));
  assert.deepEqual(calls.map(c => c.args[1] + ":" + (c.args.includes("--state") ? c.args[c.args.indexOf("--state") + 1] : "")), ["report-agent:idle", "report-agent:working", "report-agent:blocked", "release-agent:"]);
  assert.deepEqual(calls[0].args.slice(0, 9), ["pane", "report-agent", "p1", "--source", "hushavyr", "--agent", "hushavyr", "--state", "idle"]);
  assert.equal(calls[2].args[calls[2].args.indexOf("--message") + 1], "Hushavyr needs your answer");
  assert.ok(!calls[1].args.includes("--message"), "only blocked carries a message");
  const seqs = calls.map(c => Number(c.args[c.args.indexOf("--seq") + 1]));
  assert.ok(seqs.every((n, i) => i === 0 || n > seqs[i - 1]), "seq grows even when the clock does not");
  assert.deepEqual(calls[3].args.slice(0, 7), ["pane", "release-agent", "p1", "--source", "hushavyr", "--agent", "hushavyr"]);
});

test("Herdr reports never wait for Herdr: a slow or failing CLI is skipped and only the newest queued state is sent", async () => {
  const sent: string[] = [];
  let unblock!: () => void;
  const gate = new Promise<void>(resolve => { unblock = resolve; });
  let first = true;
  const run: HerdrRun = async (_bin, args) => {
    sent.push(args[1] + ":" + (args[args.indexOf("--state") + 1] ?? ""));
    if (first) { first = false; await gate; }
  };
  const reporter = new HerdrReporter(HERDR_ENV, run);
  reporter.state("working");
  reporter.state("blocked", "a");
  reporter.state("working");
  reporter.state("idle");
  assert.deepEqual(sent, ["report-agent:working"], "the caller was not blocked");
  unblock();
  await tick(); await tick();
  assert.deepEqual(sent, ["report-agent:working", "report-agent:idle"]);
  const broken = new HerdrReporter(HERDR_ENV, async () => { throw new Error("herdr gone"); });
  assert.doesNotThrow(() => broken.state("working"));
});

test("Herdr blocked messages say what is needed without file names, code or prompts", () => {
  assert.match(blockedMessage("Send exactly this text? [y/N]"), /GitHub Copilot/);
  assert.match(blockedMessage("Ask GitHub Copilot about src/secret.ts:3-9? You see the exact pseudonymized text first."), /GitHub Copilot/);
  assert.match(blockedMessage("Apply this fix?"), /change your code/);
  assert.match(blockedMessage("Apply the verified patch (fix and regression test) to your files?"), /change your code/);
  assert.match(blockedMessage("Push develop to origin?"), /git action/);
  assert.equal(blockedMessage("Did you mean /fix?"), "Hushavyr needs your answer");
  assert.doesNotMatch(blockedMessage("Ask GitHub Copilot about src/secret.ts:3-9?"), /secret|src/);
});

test("hushavyr inside a Herdr pane reports idle, working, blocked for each cloud approval, and releases on exit; outside Herdr nothing runs", { skip: process.platform === "win32" }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "hushavyr-herdr-"));
  await writeFile(join(dir, "books.js"), BOOKS);
  const log = join(dir, "herdr.log"), fakeHerdr = join(dir, "herdr"), fakeCopilot = join(dir, "fake-copilot.js");
  await writeFile(fakeHerdr, "#!" + process.execPath + "\nrequire('fs').appendFileSync(" + JSON.stringify(log) + ", JSON.stringify(process.argv.slice(2)) + '\\n');\n");
  await chmod(fakeHerdr, 0o755);
  await writeFile(fakeCopilot, "console.log('Use a parameterized query.');\n");
  const herdr = {HERDR_ENV: "1", HERDR_PANE_ID: "pane-7", HERDR_BIN_PATH: fakeHerdr, HUSHAVYR_COPILOT: fakeCopilot};
  const output = await slowSession(dir, ["/escalate on", "/escalate books.js:3-5 is this safe?", "n", "/escalate books.js:3-5 is this safe?", "y", "exit"], herdr);
  assert.match(output, /Cloud answer/, "escalation still works and still asks first");
  const calls = (await readFile(log, "utf8")).trim().split("\n").map(l => JSON.parse(l) as string[]);
  const flag = (c: string[], name: string) => c[c.indexOf(name) + 1];
  const states = calls.filter(c => c[1] === "report-agent").map(c => flag(c, "--state"));
  assert.ok(states.includes("idle") && states.includes("working") && states.includes("blocked"), states.join(","));
  const blocked = calls.filter(c => flag(c, "--state") === "blocked");
  assert.ok(blocked.length >= 2 && blocked.every(c => /GitHub Copilot/.test(flag(c, "--message"))), "each cloud approval reports blocked");
  assert.ok(calls.every(c => c[2] === "pane-7" && flag(c, "--source") === "hushavyr"));
  assert.equal(calls.at(-1)?.[1], "release-agent", "released on exit");
  assert.equal(calls.filter(c => c[1] === "release-agent").length, 1);
  const everything = calls.flat().join(" ");
  assert.ok(!/SELECT|parameterized|express|books\.js/.test(everything), "no code or file names in status reports");
  const plain = await session(dir, "http://127.0.0.1:9", ["/escalate off", "exit"], {HUSHAVYR_COPILOT: fakeCopilot});
  assert.match(plain, /Cloud escalation is off/);
  assert.equal((await readFile(log, "utf8")).trim().split("\n").length, calls.length, "nothing reported outside Herdr");
});

test("inside the Herdr app (HC_TERMINAL_ID) Hushavyr reports through OSC 7501, and HUSHAVYR_HERDR=off silences it", async () => {
  const written: string[] = [];
  const app = new HerdrReporter({HC_TERMINAL_ID: "t1p"}, async () => undefined, Date.now, 1500, t => { written.push(t); });
  assert.equal(app.enabled, true);
  app.state("idle"); app.state("idle"); app.state("working"); app.state("blocked", "ignored");
  await app.release(); await app.release();
  assert.deepEqual(written, ["idle", "working", "blocked"].map(s => "\x1b]7501;state=" + s + ":app=hushavyr\x1b\\").concat("\x1b]7501;state=clear\x1b\\"));
  const off: string[] = [];
  const quiet = new HerdrReporter({HC_TERMINAL_ID: "t1p", HUSHAVYR_HERDR: "off"}, async () => undefined, Date.now, 1500, t => { off.push(t); });
  quiet.state("working"); await quiet.release();
  assert.deepEqual(off, []);
});
