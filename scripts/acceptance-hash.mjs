// Hash of everything that ships in the extension, so an acceptance report is valid only for the exact sources it tested.
// Used by scripts/acceptance.mjs (writes it), scripts/publish.mjs and marketplace.yml (check it).
import {execFileSync} from "node:child_process";
import {readFileSync} from "node:fs";
import {createHash} from "node:crypto";
import {join} from "node:path";

export const SHIPPED = ["src", "bin", "rules", "profiles", "package.json", "package-lock.json", "tsconfig.json"];

export function sourceHash(root) {
  const git = (...a) => execFileSync("git", a, {cwd: root, encoding: "utf8"});
  const files = git("ls-files", "--cached", "--others", "--exclude-standard", "--", ...SHIPPED).split("\n").filter(Boolean).sort();
  const hash = createHash("sha256");
  for (const f of [...new Set(files)]) {
    let text;
    try { text = readFileSync(join(root, f)); } catch { continue; }
    // The version number is not tested behaviour: bumping it after the acceptance run keeps the report valid.
    if (f === "package.json" || f === "package-lock.json") {
      const json = JSON.parse(text.toString("utf8"));
      delete json.version;
      if (json.packages?.[""]) delete json.packages[""].version;
      text = JSON.stringify(json);
    }
    hash.update(f + "\0").update(text).update("\0");
  }
  return {hash: hash.digest("hex"), dirty: git("status", "--porcelain", "--", ...SHIPPED).trim() !== ""};
}

/** Throws unless acceptance/report.json passed for this version and these exact sources. */
export function checkReport(root) {
  const report = JSON.parse(readFileSync(join(root, "acceptance", "report.json"), "utf8"));
  const version = JSON.parse(readFileSync(join(root, "package.json"), "utf8")).version;
  const {hash} = sourceHash(root);
  const problems = [];
  if (report.version !== version) problems.push("report is for " + report.version + ", package is " + version);
  if (report.sourceHash !== hash) problems.push("sources changed after the acceptance run");
  if (!report.full) problems.push("acceptance run was partial");
  if (!report.passed) problems.push("acceptance run had " + (report.failures?.length ?? "?") + " failure(s)");
  if (problems.length) throw new Error("Acceptance gate: " + problems.join("; ") + ". Run npm run acceptance first.");
  return report;
}

if (process.argv[1]?.endsWith("acceptance-hash.mjs")) {
  const root = process.cwd();
  if (process.argv[2] === "--check") { const r = checkReport(root); console.log("Acceptance gate passed: " + r.version + " (" + r.date + ", " + r.model + ")"); }
  else console.log(JSON.stringify(sourceHash(root)));
}
