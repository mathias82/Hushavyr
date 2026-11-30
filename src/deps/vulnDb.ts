// Freshness of the offline CVE databases (Trivy, OSV). Only public vulnerability data is downloaded; no code or dependency list leaves the machine.
import * as vscode from "vscode";
import {dbIsStale, formatDbAge, trivyDbAgeHours} from "./dependencyAudit";
import {osvDbAgeHours} from "../scan/codeScanners";
import {downloadVulnDatabases, vulnDbsState} from "./vulnDbDownload";

export const UPDATE_VULN_DBS = "aiPrivacyRouter.updateVulnDbs";
let prompted = false;
let updating: Promise<boolean> | undefined;
const autoUpdate = () => vscode.workspace.getConfiguration("aiPrivacyRouter").get<boolean>("autoUpdateVulnDb", false);
const update = () => updating ??= updateVulnerabilityDatabases(true).finally(() => { updating = undefined; });

export async function vulnDbAges(): Promise<{trivy?: number; osv?: number}> {
  return {trivy: await trivyDbAgeHours(), osv: await osvDbAgeHours()};
}

export function vulnDbStatus(ages: {trivy?: number; osv?: number}, tools: {trivy: boolean; osv: boolean}): string {
  const label = (name: string, age?: number) => name + (age === undefined ? " " : " updated ") + formatDbAge(age);
  const parts = [tools.trivy ? label("Trivy", ages.trivy) : "", tools.osv ? label("OSV", ages.osv) : ""].filter(Boolean);
  return parts.length ? "**CVE databases:** " + parts.join(" · ") + ". CVEs published after the last update are not detected.\n\n" : "";
}

/** Downloads the Trivy and OSV databases. Asks first unless `consented` (the autoUpdateVulnDb setting). */
export async function updateVulnerabilityDatabases(consented = false): Promise<boolean> {
  if (!consented) {
    const choice = await vscode.window.showWarningMessage("Hushavyr: download the latest public CVE databases (Trivy and OSV.dev)? No code or dependency list leaves this machine; scans stay offline.",
      {modal: true}, "Download");
    if (choice !== "Download") return false;
  }
  let result = {done: [] as string[], failed: [] as string[]};
  await vscode.window.withProgress({location: vscode.ProgressLocation.Notification, title: "Hushavyr: updating CVE databases", cancellable: true}, async (progress, token) => {
    const controller = new AbortController();
    const subscription = token.onCancellationRequested(() => controller.abort());
    try {
      const roots = (vscode.workspace.workspaceFolders ?? []).filter(f => f.uri.scheme === "file").map(f => f.uri.fsPath);
      result = await downloadVulnDatabases(roots, controller.signal, name => progress.report({message: name}));
    } finally { subscription.dispose(); }
  });
  const {done, failed} = result;
  if (failed.length) void vscode.window.showErrorMessage("Hushavyr: " + failed.join(", ") + " database update failed. Check your network and that the scanner is installed.");
  else if (done.length) void vscode.window.showInformationMessage("Hushavyr: CVE databases updated (" + done.join(", ") + ").");
  else void vscode.window.showWarningMessage("Hushavyr: neither Trivy nor OSV-Scanner is installed. Run Hushavyr: Setup.");
  return done.length > 0;
}

/**
 * Before a dependency audit, when autoUpdateVulnDb is on. Waits only for a first download (no database yet) or one already
 * running; a stale database is used as is and refreshed by the returned callback, called after the offline audit so the
 * audit never reads a database that is being replaced.
 */
export async function autoUpdateIfStale(): Promise<() => void> {
  const later = (): void => undefined;
  if (!autoUpdate()) return later;
  if (updating) await updating;
  const state = await vulnDbsState();
  if (state === "missing") await update();
  return state === "stale" ? () => void update() : later;
}

/** After a dependency audit: offer an update once per session when a database is over a day old. */
export function offerUpdateIfStale(ages: {trivy?: number; osv?: number}, tools: {trivy: boolean; osv: boolean}): void {
  const stale = (tools.trivy && dbIsStale(ages.trivy)) || (tools.osv && dbIsStale(ages.osv));
  if (!stale || prompted || autoUpdate()) return;
  prompted = true;
  void vscode.window.showWarningMessage("Hushavyr: a CVE database is over a day old, so vulnerabilities published since then are missing.", "Update now", "Always update daily")
    .then(async choice => {
      if (choice === "Always update daily") await vscode.workspace.getConfiguration("aiPrivacyRouter").update("autoUpdateVulnDb", true, vscode.ConfigurationTarget.Global);
      if (choice) await updateVulnerabilityDatabases(choice === "Always update daily");
    });
}
