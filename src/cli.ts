#!/usr/bin/env node
import {readdir, readFile, stat, writeFile} from "node:fs/promises";
import {join, relative, resolve} from "node:path";
import {scanSecurity} from "./scan/securityRules";
import {scanSecrets} from "./scan/secretsScan";
import {findDependencyLine, groupVulnerabilities} from "./deps/dependencyAudit";
import {SarifResult, canonicalRule, sarifLevel, toSarif} from "./scan/sarif";
import {runScanner} from "./scan/externalScanners";
import {auditDependenciesWithOsv, runCodeScanners, statusLine} from "./scan/codeScanners";
import {loadIgnore} from "./scan/teamMemory";
import {collectImports, findVulnerableCall, vulnerableSymbols} from "./scan/reachability";
import {flowSeverity, flowTitle, initJavaParser, loadTaintRules, pythonHandler, taintFlows, TaintFile} from "./scan/taint";

const SKIP = new Set([".git", "node_modules", "target", "build", "dist", "out", "coverage", ".venv", "venv", ".next", ".idea", ".vscode", "vendor", "__pycache__", ".gradle", ".mvn", "obj", "Pods", ".terraform", ".cache", ".tox", ".mypy_cache", ".pytest_cache", "bower_components", ".nuxt", ".svelte-kit", ".turbo"]);
const SOURCE = /\.(?:java|kt|py|js|jsx|mjs|cjs|ts|tsx|go|rs|cs|rb|php|swift|mm?)$/;
const LOCKFILE = /(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|composer\.lock|Cargo\.lock|poetry\.lock|go\.sum)$/;
// In Python request handlers taint analysis decides these: a call with a constant or validated argument is not reported.
const TAINT_DECIDED = new Set(["potential-command-execution", "unsafe-dynamic-code-evaluation", "unsafe-python-deserialization", "sql-string-concatenation"]);
const CONFIG = /(?:\.(?:env|properties|ya?ml|json|xml|toml|ini|conf|plist)|^\.env(?:\..*)?)$/;

async function walk(dir: string, found: string[] = []): Promise<string[]> {
  for (const entry of await readdir(dir, {withFileTypes: true})) {
    if (entry.isDirectory()) { if (!SKIP.has(entry.name)) await walk(join(dir, entry.name), found); }
    else if (entry.isFile() && (SOURCE.test(entry.name) || CONFIG.test(entry.name))) found.push(join(dir, entry.name));
  }
  return found;
}

/** Semgrep with the bundled rule pack; returns [] when semgrep is not installed. */
async function semgrep(root: string, rules: string): Promise<SarifResult[]> {
  const result = await runScanner("semgrep", root, rules, undefined, true);
  return result.findings.map(f => ({ruleId: canonicalRule(f.rule), message: f.message ?? f.rule, path: f.path, line: f.line, level: sarifLevel(f.severity)}));
}

/** Offline scan of a folder: bundled rules, credentials and, when installed, Semgrep, FindSecBugs, Bandit, gosec, Trivy and OSV-Scanner.
 * builtinOnly skips every installed tool, so the result depends only on Hushavyr's own code (used by the benchmark gate). */
export async function scanFolder(root: string, rules: string, log: (line: string) => void = () => undefined, builtinOnly = false): Promise<SarifResult[]> {
  const results: SarifResult[] = [];
  const ignored = await loadIgnore(root);
  const taintFiles: TaintFile[] = [];
  const depFiles: {path: string; text: string}[] = [];
  for (const file of await walk(root)) {
    if ((await stat(file)).size > 200_000) continue;
    const text = await readFile(file, "utf8");
    if (text.includes("\0")) continue;
    const path = relative(root, file);
    if (ignored(path)) continue;
    if (SOURCE.test(file)) taintFiles.push({path, text});
    if (SOURCE.test(file) && collectImports(path, text).length) depFiles.push({path, text});
    if (SOURCE.test(file) || file.endsWith(".plist")) for (const issue of scanSecurity(path, text))
      results.push({ruleId: issue.rule.replace(/\W+/g, "-").toLowerCase(), message: issue.rule + ": " + issue.advice, path, line: issue.line, level: sarifLevel(issue.severity)});
    // Lockfiles hold package names and integrity hashes, never credentials.
    if (!LOCKFILE.test(file)) for (const secret of scanSecrets(text, path))
      results.push({ruleId: "hardcoded-credential", message: "Potential hardcoded credential" + (secret.rule === "Potential hardcoded credential" ? "" : " (" + secret.rule + ")") + "; value redacted", path, line: secret.line, level: secret.severity === "HIGH" ? "error" : "warning"});
  }
  const handlers = new Set(taintFiles.filter(f => pythonHandler(f.path, f.text)).map(f => f.path));
  const decided = (r: SarifResult) => handlers.has(r.path) && TAINT_DECIDED.has(r.ruleId);
  for (let i = results.length - 1; i >= 0; i--) if (decided(results[i])) results.splice(i, 1);
  await initJavaParser();
  for (const flow of taintFlows(taintFiles, await loadTaintRules(root)))
    results.push({ruleId: "taint-" + flow.kind, message: flowTitle(flow) + " (input at " + flow.source.path + ":" + flow.source.line + ")", path: flow.sink.path, line: flow.sink.line, level: sarifLevel(flowSeverity(flow))});
  if (builtinOnly) return results.filter(r => !ignored(r.path));
  const fromSemgrep = (await semgrep(root, rules)).filter(r => !decided(r));
  log("semgrep: " + fromSemgrep.length + " findings");
  for (const r of fromSemgrep) {
    const same = results.findIndex(x => x.path === r.path && x.line === r.line && x.ruleId !== "hardcoded-credential");
    if (same >= 0) results[same] = r;
    else if (!results.some(x => x.path === r.path && x.line === r.line && x.ruleId === r.ruleId)) results.push(r);
  }
  // Optional analyzers only add what is new: a line already flagged by a built-in rule or Semgrep keeps that finding.
  for (const scan of await runCodeScanners(root, {large: true, findSecBugsPlugin: process.env.HUSHAVYR_FINDSECBUGS_PLUGIN})) {
    if (scan.status !== "skipped") log(statusLine(scan));
    for (const f of scan.findings) {
      if (results.some(x => x.path === f.path && x.line === f.line && x.ruleId !== "hardcoded-credential")) continue;
      results.push({ruleId: f.rule, message: f.message + (f.cwe ? " (CWE-" + f.cwe + ")" : ""), path: f.path, line: f.line, level: sarifLevel(f.severity)});
    }
  }
  const {audit, vulnerabilities, totals} = await auditDependenciesWithOsv(root, undefined, true);
  for (const total of totals) log(total);
  for (const v of groupVulnerabilities(vulnerabilities)) for (const target of v.targets.slice(0, 3)) {
    let line = 1;
    try { line = findDependencyLine(await readFile(join(root, target), "utf8"), v.pkg, v.installed, v.via?.[target]); } catch { /* target is not a readable file */ }
    const call = findVulnerableCall(v.pkg, target + " " + (audit.manager ?? ""), vulnerableSymbols(v.pkg, v.title ?? ""), depFiles);
    results.push({ruleId: (v.source === "osv" ? "osv-" : "") + v.id, message: v.id + " in " + v.pkg + " " + v.installed + (v.fixed ? ", fixed in " + v.fixed : ", no fix available") + (v.title ? ": " + v.title : "") +
      (call ? " [vulnerable function " + call.symbol + " called at " + call.path + ":" + call.line + "]" : ""),
      path: target, line, level: sarifLevel(v.severity)});
  }
  return results.filter(r => !ignored(r.path));
}

async function main(args: string[]): Promise<void> {
  let root = ".", out = "", failOn = "high";
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--sarif") out = args[++i] ?? "";
    else if (args[i] === "--fail-on") failOn = args[++i] ?? "high";
    else if (args[i] === "--help") { console.log("Usage: hushavyr-scan [folder] [--sarif report.sarif] [--fail-on high|medium|none]"); return; }
    else root = args[i];
  }
  root = resolve(root);
  const version = (JSON.parse(await readFile(join(__dirname, "..", "package.json"), "utf8")) as {version: string}).version;
  const results = await scanFolder(root, join(__dirname, "..", "rules", "hushavyr-review.yml"), line => console.log(line));
  for (const r of results) console.log(r.level.toUpperCase() + " " + r.path + ":" + r.line + " " + r.ruleId + " - " + r.message);
  console.log(results.length + " findings (" + results.filter(r => r.level === "error").length + " errors). Nothing left this machine.");
  if (out) await writeFile(out, JSON.stringify(toSarif(results, version), null, 2));
  const failing = failOn === "none" ? [] : results.filter(r => r.level === "error" || (failOn === "medium" && r.level === "warning"));
  if (failing.length) process.exitCode = 1;
}
if (require.main === module) main(process.argv.slice(2)).catch((error: Error) => { console.error("Scan failed:", error.message); process.exitCode = 2; });
