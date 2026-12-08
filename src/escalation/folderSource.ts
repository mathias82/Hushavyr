import {readdir, readFile, stat} from "node:fs/promises";
import {join, relative, sep} from "node:path";
import {scanSecrets} from "../scan/secretsScan";

const TEXT = /\.(?:java|kt|kts|scala|groovy|[cm]?[jt]sx?|py|go|cs|php|rb|rs|swift|mm?|c|cc|cpp|h|hpp|md|txt|sql|ya?ml|json|xml|properties|http|sh|html|css)$/i;
const SKIP_DIRS = new Set([".git", "node_modules", "target", "build", "dist", "out", "coverage", ".venv", "venv", "env", "__pycache__", ".next", ".idea",
  ".vscode", "vendor", "bin", "obj", ".gradle", ".mvn", ".hushavyr", "Pods", "DerivedData"]);
const MAX_FILES = 200, MAX_FILE_BYTES = 400_000;

export interface FolderSource {files: {display: string; text: string}[]; skipped: {display: string; reason: string}[]}

/** Text files under a folder for /escalate. Ignored files, files with a possible secret and binaries are skipped and reported, never sent. */
export async function collectFolder(root: string, cwd: string, isIgnored: (display: string) => boolean): Promise<FolderSource> {
  const out: FolderSource = {files: [], skipped: []};
  const walk = async (dir: string): Promise<void> => {
    const entries = await readdir(dir, {withFileTypes: true}).catch(() => []);
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const e of entries) {
      if (out.files.length >= MAX_FILES) return;
      const abs = join(dir, e.name), display = relative(cwd, abs).split(sep).join("/");
      if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name) && !e.name.startsWith(".")) await walk(abs); continue; }
      if (!e.isFile() || !TEXT.test(e.name) || /\.min\.[cm]?js$|\.d\.ts$/i.test(e.name)) continue;
      if (isIgnored(display)) { out.skipped.push({display, reason: "listed in .hushavyr/ignore"}); continue; }
      if ((await stat(abs)).size > MAX_FILE_BYTES) { out.skipped.push({display, reason: "too large"}); continue; }
      const text = await readFile(abs, "utf8");
      if (text.includes("\0")) continue;
      if (scanSecrets(text).length) { out.skipped.push({display, reason: "possible secret"}); continue; }
      out.files.push({display, text});
    }
  };
  await walk(root);
  return out;
}
