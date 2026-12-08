import {Exec} from "./branches";
import {execFile} from "node:child_process";

const defaultExec: Exec = (cmd, args, cwd) => new Promise((resolve, reject) =>
  execFile(cmd, args, {cwd, maxBuffer: 8 * 1024 * 1024, timeout: 60_000}, (error, stdout, stderr) =>
    error ? reject(new Error((stderr || error.message).trim())) : resolve(stdout)));

const MAX_LINES = 400;

/** Uncommitted changes against HEAD (staged and unstaged), optionally for one path; new untracked files are listed by name. */
export async function workingDiff(root: string, path = "", exec: Exec = defaultExec): Promise<string> {
  try { await exec("git", ["rev-parse", "--is-inside-work-tree"], root); } catch { return "This folder is not a git repository."; }
  const target = path.trim() ? ["--", path.trim()] : [];
  let head = true;
  try { await exec("git", ["rev-parse", "--verify", "--quiet", "HEAD"], root); } catch { head = false; }
  const base = head ? ["HEAD"] : [];
  let diff: string;
  try { diff = await exec("git", ["diff", "--no-color", "--no-ext-diff", ...base, ...target], root); } catch (error) { return "git diff failed: " + (error as Error).message.split("\n")[0]; }
  let untracked = "";
  try { untracked = await exec("git", ["ls-files", "--others", "--exclude-standard", ...target], root); } catch { /* untracked list is optional */ }
  const lines = diff.split("\n");
  const shown = lines.length > MAX_LINES ? lines.slice(0, MAX_LINES).join("\n") + "\n… (" + (lines.length - MAX_LINES) + " more lines; use git diff for all)" : diff.trimEnd();
  const fresh = untracked.split("\n").filter(Boolean);
  const extra = fresh.length ? "\n\nNew files not yet tracked:\n" + fresh.slice(0, 50).map(f => "  + " + f).join("\n") + (fresh.length > 50 ? "\n  …" : "") : "";
  return shown || fresh.length ? shown + extra : "No uncommitted changes" + (path.trim() ? " in " + path.trim() : "") + ".";
}
