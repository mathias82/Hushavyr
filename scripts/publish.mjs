#!/usr/bin/env node
// The only way to publish: checks the acceptance gate, then starts marketplace.yml once (no retries, see Marketplace policy).
import {execFileSync} from "node:child_process";
import {checkReport} from "./acceptance-hash.mjs";

const root = process.cwd();
const report = checkReport(root);
const status = execFileSync("git", ["status", "--porcelain"], {cwd: root, encoding: "utf8"});
if (status.trim()) throw new Error("Commit everything (including acceptance/report.json) before publishing.");
execFileSync("git", ["fetch", "-q", "origin", "main"], {cwd: root});
const local = execFileSync("git", ["rev-parse", "HEAD"], {cwd: root, encoding: "utf8"}).trim();
const remote = execFileSync("git", ["rev-parse", "origin/main"], {cwd: root, encoding: "utf8"}).trim();
if (local !== remote) throw new Error("Push main first: HEAD " + local.slice(0, 7) + " is not origin/main " + remote.slice(0, 7) + ".");
console.log("Acceptance " + report.version + " passed " + report.date + ". Publishing once.");
execFileSync("gh", ["workflow", "run", "marketplace.yml", "-f", "publish=true"], {cwd: root, stdio: "inherit"});
