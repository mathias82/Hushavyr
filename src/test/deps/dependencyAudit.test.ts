import { test } from "node:test";
import { strict as assert } from "node:assert";
import { parseTrivyVulnerabilities } from "../../deps/dependencyAudit";
test("lists CVEs worst-first with fixed versions and sanitized text", () => {
  const result = parseTrivyVulnerabilities({Results: [{Target: "pom.xml", Vulnerabilities: [
    {VulnerabilityID: "CVE-2024-0002", PkgName: "a", InstalledVersion: "1.0", Severity: "LOW", Title: "low"},
    {VulnerabilityID: "CVE-2024-0001", PkgName: "b", InstalledVersion: "2.0", FixedVersion: "2.1", Severity: "CRITICAL", Title: "bad\n[x](y)\u0000"},
    {PkgName: "no id"}
  ]}, {Target: "empty"}]});
  assert.deepEqual(result.map(v => v.id), ["CVE-2024-0001", "CVE-2024-0002"]);
  assert.equal(result[0].fixed, "2.1");
  assert.equal(result[1].fixed, undefined);
  assert.doesNotMatch(result[0].title, /[\n\u0000]/);
  assert.deepEqual(parseTrivyVulnerabilities(null), []);
});
import { groupVulnerabilities, findDependencyLine } from "../../deps/dependencyAudit";
test("groups the same CVE across manifests into one row", () => {
  const v = {id: "CVE-2026-1", pkg: "g:a", installed: "1", severity: "MEDIUM", title: "", target: "pom.xml"};
  const groups = groupVulnerabilities([v, {...v}, {...v, target: "mod/pom.xml"}, {...v, installed: "2"}]);
  assert.equal(groups.length, 2);
  assert.deepEqual(groups[0].targets, ["pom.xml", "mod/pom.xml"]);
});
test("finds the declaration line per manifest type, falling back to line 1", () => {
  assert.equal(findDependencyLine("<project>\n<dependency>\n <artifactId>opentelemetry-api</artifactId>\n", "io.opentelemetry:opentelemetry-api"), 3);
  assert.equal(findDependencyLine('{\n "dependencies": {\n  "lodash": "4.0.0"\n }\n}', "lodash"), 3);
  assert.equal(findDependencyLine("flask==1.0\nrequests>=2", "requests"), 2);
  assert.equal(findDependencyLine("<project/>", "g:inherited"), 1);
});
test("finds version properties that pin an inherited dependency", () => {
  assert.equal(findDependencyLine("<properties>\n <java>21</java>\n <opentelemetry.version>1.62.0</opentelemetry.version>\n</properties>", "io.opentelemetry:opentelemetry-api", "1.62.0"), 3);
});
import {bumpVersion, firstFixedVersion, parseMarkerMessage} from "../../deps/dependencyAudit";
import {relatedScriptSources, localImportSpecifiers} from "../../review/relatedJava";
import {tr} from "../../vscode/i18n";
import {mkdtemp, mkdir, writeFile} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {pathToFileURL} from "node:url";

test("bumps only the exact installed version on a line", () => {
  assert.equal(bumpVersion("<otel.version>1.62.0</otel.version>", "1.62.0", "1.67.0"), "<otel.version>1.67.0</otel.version>");
  assert.equal(bumpVersion("<v>11.62.0</v>", "1.62.0", "1.67.0"), undefined);
  assert.equal(bumpVersion("<artifactId>x</artifactId>", "1.62.0", "1.67.0"), undefined);
});

test("prefers a fixed version in the installed major line", () => {
  assert.equal(firstFixedVersion("2.0.1, 1.9.5", "1.4.0"), "1.9.5");
  assert.equal(firstFixedVersion("no fix", "1.0.0"), undefined);
});

test("reads fix data back from marker messages", () => {
  assert.deepEqual(parseMarkerMessage("CVE-2026-1 in io.x:y 1.0.0 (HIGH). Fixed in 1.1.0, 2.0.0."),
    {id: "CVE-2026-1", pkg: "io.x:y", installed: "1.0.0", fixed: "1.1.0, 2.0.0"});
  assert.equal(parseMarkerMessage("CVE-2026-1 in io.x:y 1.0.0 (HIGH). No fix available."), undefined);
});

test("translates to Greek and falls back to English", () => {
  assert.equal(tr("el", "noFix"), "δεν υπάρχει διόρθωση");
  assert.equal(tr("fr", "noFix"), "no fix available");
});

test("follows relative imports in TypeScript and Python without leaving the project", async () => {
  const root = await mkdtemp(join(tmpdir(), "hv-"));
  await mkdir(join(root, "src"));
  await writeFile(join(root, "src", "a.ts"), 'import {b} from "./b";\nimport x from "../../outside";\n');
  await writeFile(join(root, "src", "b.ts"), "export const b = 1;\n");
  await writeFile(join(root, "src", "m.py"), "from .helper import f\n");
  await writeFile(join(root, "src", "helper.py"), "def f(): pass\n");
  const ts = await relatedScriptSources(root, {path: pathToFileURL(join(root, "src", "a.ts")).toString(), text: 'import {b} from "./b";\nimport x from "../../outside";\n'});
  assert.deepEqual(ts.map(s => s.path), ["src/b.ts"]);
  const py = await relatedScriptSources(root, {path: pathToFileURL(join(root, "src", "m.py")).toString(), text: "from .helper import f\n"});
  assert.deepEqual(py.map(s => s.path), ["src/helper.py"]);
  assert.deepEqual(localImportSpecifiers("a.ts", "const a = require('./x');"), ["./x"]);
});
import {dbAgeDays} from "../../deps/dependencyAudit";
test("computes vulnerability database age in whole days", () => {
  const now = Date.parse("2026-11-21T00:00:00Z");
  assert.equal(dbAgeDays('{"UpdatedAt":"2026-11-10T00:00:00Z"}', now), 11);
  assert.equal(dbAgeDays("not json", now), undefined);
});
import {findingFix, fixWindow, parseReviewMessage, parseReplacement, isPlausibleFix, fitFix} from "../../fix/fixEdit";
import {parseChangedFiles} from "../../git/changedFiles";
test("fix window stays inside the file", () => {
  assert.deepEqual(fixWindow(100, 0), {start: 0, end: 6});
  assert.deepEqual(fixWindow(5, 4), {start: 1, end: 4});
});
test("reads title and fix from review markers and rejects bad replacements", () => {
  assert.deepEqual(parseReviewMessage("Potential: NPE on null\nFix: add a check\nTest: x"), {title: "NPE on null", fix: "add a check"});
  assert.equal(parseReviewMessage("CVE-1 in a 1 (HIGH). Fixed in 2."), undefined);
  assert.equal(parseReplacement('{"replacement":""}'), undefined);
  assert.equal(parseReplacement("nope"), undefined);
  assert.equal(parseReplacement('{"replacement":"a\\nb\\n"}'), "a\nb");
  assert.equal(isPlausibleFix(["a"], "a"), false);
  assert.equal(isPlausibleFix(["a"], "b"), true);
  // A real qwen2.5-coder:14b answer returned only the fixed line for a 9-line excerpt.
  const excerpt = ["", "app.get(\"/books\", (req, res) => {", "  const id = req.query.id;", "  db.query(\"SELECT * FROM books WHERE id = \" + id, cb);", "});", "", "const adminPassword = \"x\";", "app.listen(3000);", ""];
  const fixed = "  db.query(\"SELECT * FROM books WHERE id = ?\", [id], cb);";
  assert.equal(isPlausibleFix(excerpt, fixed), false, "dropping the unrelated lines would delete code");
  assert.deepEqual(fitFix(excerpt, fixed, 3), {start: 3, end: 3, text: fixed}, "a lone corrected line replaces only the marked line");
  assert.deepEqual(fitFix(excerpt, fixed.trim(), 3), {start: 3, end: 3, text: fixed}, "a lone line keeps the original indentation");
  const whole = excerpt.join("\n").replace("= \" + id, cb", "= ?\", [id], cb");
  assert.deepEqual(fitFix(excerpt, whole, 3), {start: 0, end: 8, text: whole});
  assert.equal(fitFix(excerpt, "app.listen(3000);", 3), undefined, "a line unrelated to the marked one is refused");
  // A real qwen3-coder:30b answer returned only the method, without the next method's signature in the excerpt.
  const java = ["", "    public int total(List<String> skus, int quantity) {", "        int sum = 0;", "        for (int i = 0; i <= skus.size(); i++) {",
    "            sum += unitPrice(skus.get(i)) * quantity;", "        }", "        return sum;", "    }", "", "    public String label(String sku) {"];
  const method = java.slice(1, 8).join("\n").replace("i <= skus", "i < skus");
  assert.deepEqual(fitFix(java, method, 3), {start: 1, end: 7, text: method}, "lines the model left out at the edges are kept");
});
test("changed file list drops traversal, lockfiles and build output", () => {
  assert.deepEqual(parseChangedFiles("src/a.ts\n../x.ts\n/etc/p.py\npackage-lock.json\nnode_modules/q/i.js\ndist/b.js\nREADME.md\nsrc/B.java"), ["src/a.ts", "src/B.java"]);
});
test("/scan-changed files: uncommitted and new code files in git, undefined outside git", async () => {
  const {uncommittedFiles} = await import("../../git/changedFiles");
  const {execFileSync} = await import("node:child_process");
  const {mkdtempSync: tmp, writeFileSync: write, realpathSync} = await import("node:fs");
  const {tmpdir} = await import("node:os");
  const {join} = await import("node:path");
  const plain = realpathSync(tmp(join(tmpdir(), "hush-nogit-")));
  assert.equal(await uncommittedFiles(plain), undefined);
  const repo = realpathSync(tmp(join(tmpdir(), "hush-git-")));
  const git = (...args: string[]) => execFileSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", ...args], {cwd: repo});
  git("init", "-q");
  write(join(repo, "A.java"), "class A {}\n");
  write(join(repo, "B.java"), "class B {}\n");
  git("add", "."); git("commit", "-qm", "init");
  assert.deepEqual([...(await uncommittedFiles(repo))!], []);
  write(join(repo, "A.java"), "class A { int x; }\n");
  write(join(repo, "C.java"), "class C {}\n");
  assert.deepEqual([...(await uncommittedFiles(repo))!].sort(), [join(repo, "A.java"), join(repo, "C.java")]);
});

import {auditDependencies} from "../../deps/dependencyAudit";
import {mkdtempSync, mkdirSync, writeFileSync} from "node:fs";
import {join as joinPath} from "node:path";
test("manifests in direct subfolders are detected and a bare package.json gets a lockfile hint", async () => {
  const bare = mkdtempSync(joinPath(tmpdir(), "hush-deps-"));
  writeFileSync(joinPath(bare, "package.json"), "{}");
  const none = await auditDependencies(bare);
  assert.equal(none.status, "unsupported");
  assert.match(none.note, /package-lock-only/);
  mkdirSync(joinPath(bare, "api"));
  writeFileSync(joinPath(bare, "api", "requirements.txt"), "flask==0.12\n");
  const nested = await auditDependencies(bare);
  assert.equal(nested.manager, "pip");
  assert.match(nested.note, /package-lock-only/);
});

test("finds copied-in browser libraries by their banner and ignores plugins that mention them", async () => {
  const {findVendoredLibraries, vendoredLibrary} = await import("../../deps/dependencyAudit");
  assert.deepEqual(vendoredLibrary("/*! jQuery v1.11.3 | (c) 2005, 2015 jQuery Foundation"), {pkg: "jquery", version: "1.11.3"});
  assert.deepEqual(vendoredLibrary("/*! jQuery UI - v1.11.4 - 2015-03-11"), {pkg: "jquery-ui", version: "1.11.4"});
  assert.equal(vendoredLibrary("/*! jQuery Validation Plugin v1.13.1 requires jQuery 1.7+"), undefined);
  assert.equal(vendoredLibrary("/*! Buttons for DataTables 1.2.0\n * SpryMedia"), undefined);
  assert.equal(vendoredLibrary("/*!\n Responsive 1.0.6\n*/\nthrow\"DataTables Responsive requires DataTables 1.10.1 or newer\""), undefined);
  assert.deepEqual(vendoredLibrary("/*!\n * jQuery JavaScript Library v1.12.3\n"), {pkg: "jquery", version: "1.12.3"});
  assert.equal(vendoredLibrary("x".repeat(500) + "/*! jQuery v1.11.3"), undefined);
  const root = mkdtempSync(joinPath(tmpdir(), "hush-vendored-"));
  mkdirSync(joinPath(root, "html", "DataTables-1.10.12", "js"), {recursive: true});
  mkdirSync(joinPath(root, "node_modules", "jquery"), {recursive: true});
  writeFileSync(joinPath(root, "html", "jquery.min.js"), "/*! jQuery v1.11.3 | (c) jQuery Foundation */");
  writeFileSync(joinPath(root, "html", "copy.js"), "/*! jQuery v1.11.3 */");
  writeFileSync(joinPath(root, "html", "DataTables-1.10.12", "js", "jquery.dataTables.js"), "/*! DataTables 1.10.12\n * ©2008-2015 SpryMedia */");
  writeFileSync(joinPath(root, "node_modules", "jquery", "jquery.js"), "/*! jQuery v3.7.1 */");
  const libs = (await findVendoredLibraries(root)).map(l => l.pkg + "@" + l.version).sort();
  assert.deepEqual(libs, ["datatables.net@1.10.12", "jquery@1.11.3"]);
  const {planDependencyFix} = await import("../../deps/dependencyAudit");
  const plan = planDependencyFix("html/jquery.min.js", {id: "CVE-2020-11023", pkg: "jquery", installed: "1.11.3", fixed: "3.5.0"}, "/*! jQuery v1.11.3 */");
  assert.equal(plan?.manual, true, "a copied-in library is never edited by the model");
  assert.match(plan!.advice, /replace the copied-in jquery\.min\.js with jquery 3\.5\.0/);
});

import {dbAgeHours, dbIsStale, formatDbAge} from "../../deps/dependencyAudit";
import {osvDbAgeHours} from "../../scan/codeScanners";
test("CVE database age uses the download time and flags anything over a day as stale", async () => {
  const now = Date.parse("2026-11-21T12:00:00Z");
  assert.equal(dbAgeHours(JSON.stringify({UpdatedAt: "2026-11-01T00:00:00Z", DownloadedAt: "2026-11-21T09:30:00Z"}), now), 2);
  assert.equal(dbAgeHours("{}", now), undefined);
  assert.deepEqual([formatDbAge(5), formatDbAge(72), formatDbAge(undefined)], ["5 h ago", "3 days ago", "not downloaded"]);
  assert.deepEqual([dbIsStale(24), dbIsStale(25), dbIsStale(undefined)], [false, true, true]);
  const dir = await mkdtemp(join(tmpdir(), "osvdb-"));
  assert.equal(await osvDbAgeHours([dir]), undefined);
  await mkdir(join(dir, "npm"));
  await writeFile(join(dir, "npm", "all.zip"), "x");
  assert.equal(await osvDbAgeHours([dir], Date.now() + 3.5 * 3_600_000), 3);
});

test("findingFix gives scanner, data-flow and secret findings a fix by kind; dependency CVEs are left to the upgrade quick fix", () => {
  assert.match(findingFix("HIGH · SQL injection: request input reaches this sink · sink src/books.js:9 · input src/books.js:8")!.fix, /parameterized query/);
  assert.equal(findingFix("HIGH · SQL injection: request input reaches this sink · sink src/books.js:9 · input src/books.js:8")!.title, "SQL injection: request input reaches this sink");
  assert.match(findingFix("MEDIUM · Open redirect: request input reaches this sink")!.fix, /relative path/);
  assert.match(findingFix("Potential hardcoded credential (AWS key); value redacted")!.fix, /environment variable/);
  assert.equal(findingFix("Null check\nFix: guard the value")!.fix, "guard the value");
  assert.equal(findingFix("CVE-2018-1000656 in flask 0.12.2 (HIGH). Fixed in 0.12.3."), undefined);
});

test("dependency fix: exact command for direct and transitive packages", async () => {
  const {dependencyFix, isDirectDependency, manifestFor} = await import("../../deps/dependencyAudit");
  assert.equal(manifestFor("web/package-lock.json"), "web/package.json");
  assert.equal(manifestFor("go.sum"), "go.mod");
  const pkg = "{\n  \"dependencies\": {\"lodash\": \"^4.17.20\"}\n}";
  assert.ok(isDirectDependency(pkg, "lodash"));
  assert.ok(!isDirectDependency(pkg, "minimist"));
  assert.ok(!isDirectDependency("require (\n\tgolang.org/x/net v0.1.0 // indirect\n)", "golang.org/x/net"));
  assert.match(dependencyFix("package-lock.json", "lodash", "4.17.20", "4.17.21", true)!, /npm install lodash@4\.17\.21/);
  assert.match(dependencyFix("package-lock.json", "minimist", "1.2.5", "1.2.6", false)!, /overrides/);
  assert.match(dependencyFix("go.sum", "golang.org/x/net", "v0.1.0", "0.17.0", false)!, /go get golang\.org\/x\/net@v0\.17\.0/);
  assert.match(dependencyFix("pom.xml", "org.yaml:snakeyaml", "1.33", "2.0", true)!, /<version>2\.0<\/version>/);
  assert.equal(dependencyFix("package-lock.json", "lodash", "4.17.20", undefined, true), undefined);
});

test("reads a dependency CVE back from markers, CLI lines and chat rows", async () => {
  const {parseDependencyFinding} = await import("../../deps/dependencyAudit");
  const expected = {id: "CVE-2021-23337", pkg: "lodash", installed: "4.17.20", fixed: "4.17.21"};
  assert.deepEqual(parseDependencyFinding("CVE-2021-23337 in lodash 4.17.20 (HIGH). Fixed in 4.17.21."), expected);
  assert.deepEqual(parseDependencyFinding("CVE-2021-23337 in lodash 4.17.20, fixed in 4.17.21: Command injection"), expected);
  assert.deepEqual(parseDependencyFinding("HIGH · CVE-2021-23337 lodash 4.17.20 · fixed in 4.17.21 · package-lock.json:12"), expected);
  assert.deepEqual(parseDependencyFinding("HIGH · CVE-2021-23337 · lodash 4.17.20 · διορθώνεται στο 4.17.21 · σε package-lock.json:12"), expected);
  assert.equal(parseDependencyFinding("CVE-2021-23337 in lodash 4.17.20 (HIGH). No fix available.")?.fixed, undefined);
  assert.equal(parseDependencyFinding("SQL injection: user input reaches query"), undefined);
});

test("plans a dependency upgrade: deterministic bump when direct, model edit otherwise", async () => {
  const {acceptManifestEdit, planDependencyFix} = await import("../../deps/dependencyAudit");
  const pkg = "{\n  \"dependencies\": {\n    \"lodash\": \"4.17.20\"\n  }\n}\n";
  const direct = planDependencyFix("app/package-lock.json", {id: "CVE-1", pkg: "lodash", installed: "4.17.20", fixed: "4.17.21"}, pkg, "app/package.json")!;
  assert.equal(direct.manifest, "app/package.json");
  assert.equal(direct.then, "npm install");
  assert.equal(direct.updated, pkg.replace("4.17.20", "4.17.21"));
  const minimist = {id: "CVE-2", pkg: "minimist", installed: "1.2.5", fixed: "1.2.6"};
  const transitive = planDependencyFix("app/package-lock.json", minimist, pkg, "app/package.json")!;
  assert.equal(transitive.updated, undefined);
  assert.match(transitive.advice, /overrides/);
  assert.equal(planDependencyFix("package-lock.json", {id: "CVE-3", pkg: "x", installed: "1.0.0"}, pkg), undefined);
  const edited = pkg.replace("}\n}", "},\n  \"overrides\": {\"minimist\": \"1.2.6\"}\n}");
  assert.ok(acceptManifestEdit("package.json", pkg, edited, minimist));
  assert.ok(!acceptManifestEdit("package.json", pkg, edited.replace("},\n  \"overrides\"", "}\n  \"overrides\""), minimist), "invalid JSON");
  assert.ok(!acceptManifestEdit("package.json", pkg, pkg, minimist), "no change");
});

test("vulnDbsState: missing waits for a first download, stale is scanned as is and refreshed later", {skip: process.platform === "win32"}, async () => {
  const {mkdtemp, mkdir, writeFile: write, chmod} = await import("node:fs/promises");
  const {tmpdir} = await import("node:os");
  const {join: joinPath} = await import("node:path");
  const {vulnDbsState} = await import("../../deps/vulnDbDownload");
  const dir = await mkdtemp(joinPath(tmpdir(), "hushavyr-db-"));
  const bin = joinPath(dir, "bin"), cache = joinPath(dir, "trivy");
  await mkdir(bin);
  await write(joinPath(bin, "trivy"), "#!/bin/sh\nexit 0\n");
  await chmod(joinPath(bin, "trivy"), 0o755);
  const saved = {HOME: process.env.HOME, PATH: process.env.PATH, TRIVY_CACHE_DIR: process.env.TRIVY_CACHE_DIR, OSV: process.env.OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY};
  Object.assign(process.env, {HOME: dir, PATH: bin, TRIVY_CACHE_DIR: cache, OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY: joinPath(dir, "osv")});
  try {
    assert.equal(await vulnDbsState(), "missing");
    await mkdir(joinPath(cache, "db"), {recursive: true});
    await write(joinPath(cache, "db", "metadata.json"), JSON.stringify({DownloadedAt: new Date(Date.now() - 48 * 3_600_000).toISOString()}));
    assert.equal(await vulnDbsState(), "stale");
    await write(joinPath(cache, "db", "metadata.json"), JSON.stringify({DownloadedAt: new Date().toISOString()}));
    assert.equal(await vulnDbsState(), "fresh");
  } finally {
    process.env.PATH = saved.PATH;
    process.env.HOME = saved.HOME;
    if (saved.TRIVY_CACHE_DIR === undefined) delete process.env.TRIVY_CACHE_DIR; else process.env.TRIVY_CACHE_DIR = saved.TRIVY_CACHE_DIR;
    if (saved.OSV === undefined) delete process.env.OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY; else process.env.OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY = saved.OSV;
  }
});

test("a transitive CVE points at the direct dependency that brings it in", () => {
  const [v] = parseTrivyVulnerabilities({Results: [{Target: "admin-service/pom.xml",
    Packages: [
      {ID: "app", Relationship: "root", DependsOn: ["web"]},
      {ID: "web", Name: "org.springframework.boot:spring-boot-starter-web", Relationship: "direct", DependsOn: ["json"]},
      {ID: "json", Name: "org.springframework.boot:spring-boot-starter-json", Relationship: "indirect", DependsOn: ["jc"]},
      {ID: "jc", Name: "com.fasterxml.jackson.core:jackson-core", Relationship: "indirect"}],
    Vulnerabilities: [{VulnerabilityID: "CVE-2025-1", PkgID: "jc", PkgName: "com.fasterxml.jackson.core:jackson-core", InstalledVersion: "2.17.2", Severity: "HIGH"}]}]});
  assert.equal(v.via, "org.springframework.boot:spring-boot-starter-web");
  const [group] = groupVulnerabilities([v]);
  const pom = "<project>\n<dependencies>\n<dependency>\n <groupId>org.springframework.boot</groupId>\n <artifactId>spring-boot-starter-web</artifactId>\n</dependency>";
  assert.equal(findDependencyLine(pom, group.pkg, group.installed, group.via?.["admin-service/pom.xml"]), 5);
  assert.equal(findDependencyLine("<project/>", group.pkg, group.installed, group.via?.["admin-service/pom.xml"]), 1);
});

test("Maven transitive CVE is pinned in <dependencyManagement> without the model: new block, existing block, managed version bumped", async () => {
  const {pinInDependencyManagement, planDependencyFix} = await import("../../deps/dependencyAudit");
  const deps = "  <dependencies>\n    <dependency>\n      <groupId>x</groupId>\n      <artifactId>web</artifactId>\n    </dependency>\n  </dependencies>\n";
  const pom = "<project>\n" + deps + "</project>\n";
  const finding = {id: "CVE-2026-22740", pkg: "org.springframework:spring-webflux", installed: "6.1.13", fixed: "7.0.7, 6.2.18"};
  const plan = planDependencyFix("pom.xml", finding, pom, "pom.xml")!;
  assert.equal(plan.updated, "<project>\n" + deps + "  <dependencyManagement>\n    <dependencies>\n      <dependency>\n        <groupId>org.springframework</groupId>\n" +
    "        <artifactId>spring-webflux</artifactId>\n        <version>6.2.18</version>\n      </dependency>\n    </dependencies>\n  </dependencyManagement>\n</project>\n");
  const managed = "<project>\n  <dependencyManagement>\n    <dependencies>\n      <dependency>\n        <groupId>a</groupId>\n        <artifactId>bom</artifactId>\n      </dependency>\n    </dependencies>\n  </dependencyManagement>\n</project>\n";
  const added = pinInDependencyManagement(managed, "org.springframework", "spring-webflux", "6.2.18")!;
  assert.match(added, /<artifactId>bom<\/artifactId>\n      <\/dependency>\n      <dependency>\n        <groupId>org\.springframework<\/groupId>[\s\S]*<version>6\.2\.18<\/version>\n      <\/dependency>\n    <\/dependencies>\n  <\/dependencyManagement>/);
  const old = managed.replace("<groupId>a</groupId>\n        <artifactId>bom</artifactId>", "<groupId>org.springframework</groupId>\n        <artifactId>spring-webflux</artifactId>\n        <version>6.1.13</version>");
  assert.equal(pinInDependencyManagement(old, "org.springframework", "spring-webflux", "6.2.18"), old.replace("6.1.13", "6.2.18"));
  assert.equal(pinInDependencyManagement(old.replace("6.1.13", "${webflux.version}"), "org.springframework", "spring-webflux", "6.2.18"), undefined, "a property version is left to the model");
});
import {bumpSwiftRequirement, planDependencyFix, isDirectDependency, manifestFor} from "../../deps/dependencyAudit";
test("Swift packages: URL lookup, Package.swift and Xcode bumps, transitive stays manual", () => {
  const pkg = "github.com/apple/swift-nio";
  const swift = '.package(url: "https://github.com/vapor/vapor.git", from: "4.0.0"),\n.package(\n    url: "https://github.com/apple/swift-nio.git",\n    from: "2.0.0"\n),';
  assert.equal(findDependencyLine('"location" : "https://github.com/apple/swift-nio.git",', pkg, "2.0.0"), 1);
  assert.ok(isDirectDependency(swift, pkg));
  assert.ok(!isDirectDependency(swift, "github.com/apple/swift-log"));
  assert.match(bumpSwiftRequirement(swift, pkg, "2.13.1")!, /from: "2\.13\.1"/);
  assert.match(bumpSwiftRequirement(swift, pkg, "2.13.1")!, /vapor\.git", from: "4\.0\.0"/);
  assert.equal(bumpSwiftRequirement('.package(url: "https://github.com/apple/swift-nio.git", branch: "main"),', pkg, "2.13.1"), undefined);
  const pbx = 'repositoryURL = "https://github.com/apple/swift-nio.git";\nrequirement = {\n kind = upToNextMajorVersion;\n minimumVersion = 2.0.0;\n};';
  assert.match(bumpSwiftRequirement(pbx, pkg, "2.13.1")!, /minimumVersion = 2\.13\.1;/);
  assert.equal(manifestFor("/p/App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved"), "/p/App.xcodeproj/project.pbxproj");
  assert.equal(manifestFor("/p/Package.resolved"), "/p/Package.swift");
  const finding = {id: "CVE-1", pkg, installed: "2.0.0", fixed: "2.13.1"};
  const plan = planDependencyFix("/p/Package.resolved", finding, swift, "/p/Package.swift")!;
  assert.equal(plan.then, "swift package update swift-nio");
  const transitive = planDependencyFix("/p/Package.resolved", {...finding, pkg: "github.com/apple/swift-log"}, swift, "/p/Package.swift")!;
  assert.ok(transitive.manual && /swift package update swift-log/.test(transitive.advice));
});
