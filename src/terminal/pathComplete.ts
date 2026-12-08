import {readdirSync, type Dirent} from "node:fs";
import {isAbsolute, join} from "node:path";

const SKIPPED_DIRS = new Set([".git", "node_modules", "target", "build", "dist", "out"]);

/** Tab completion for the last word of "/command words": files and folders under cwd. Returns [matches, the word being completed]. */
export function completePath(line: string, cwd: string): [string[], string] {
  const m = /^\/[a-z-]+\s+(?:.*\s)?(\S*)$/i.exec(line);
  if (!m) return [[], line];
  const word = m[1];
  const slash = word.lastIndexOf("/");
  const dirPart = word.slice(0, slash + 1), prefix = word.slice(slash + 1);
  let entries: Dirent[];
  try { entries = readdirSync(isAbsolute(dirPart) ? dirPart : join(cwd, dirPart), {withFileTypes: true}); } catch { return [[], word]; }
  const hits = entries
    .filter(e => e.name.startsWith(prefix) && !(e.isDirectory() && SKIPPED_DIRS.has(e.name)) && (prefix.startsWith(".") || !e.name.startsWith(".")))
    .map(e => dirPart + e.name + (e.isDirectory() ? "/" : ""))
    .sort();
  return [hits, word];
}
