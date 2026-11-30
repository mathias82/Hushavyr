/** Starts `ollama serve` at login (macOS LaunchAgent, Linux systemd user unit, Windows Startup folder) with OLLAMA_SERVE_ENV. No VS Code API. */
import {execFile} from "node:child_process";
import {existsSync} from "node:fs";
import {mkdir, writeFile} from "node:fs/promises";
import {homedir} from "node:os";
import {delimiter, dirname, join} from "node:path";

/** Ollama server environment: flash attention and an 8-bit KV cache roughly halve context memory with no visible quality loss. */
export const OLLAMA_SERVE_ENV = {OLLAMA_FLASH_ATTENTION: "1", OLLAMA_KV_CACHE_TYPE: "q8_0"};

export interface AutostartPaths { file: string; vendor?: string }

/** The file Hushavyr writes, and the one an Ollama installer may already have created (then nothing is needed). */
export function autostartPaths(platform: NodeJS.Platform, home = homedir(), env: NodeJS.ProcessEnv = process.env): AutostartPaths | undefined {
  if (platform === "darwin") return {file: join(home, "Library", "LaunchAgents", "dev.hushavyr.ollama.plist")};
  if (platform === "linux") return {file: join(env.XDG_CONFIG_HOME || join(home, ".config"), "systemd", "user", "hushavyr-ollama.service"), vendor: "/etc/systemd/system/ollama.service"};
  if (platform === "win32") {
    const startup = join(env.APPDATA || join(home, "AppData", "Roaming"), "Microsoft", "Windows", "Start Menu", "Programs", "Startup");
    return {file: join(startup, "hushavyr-ollama.vbs"), vendor: join(startup, "Ollama.lnk")};
  }
  return undefined;
}

/** True when Ollama already starts at login, or this platform is not supported (so setup offers nothing). */
export function autostartReady(platform: NodeJS.Platform, home = homedir(), env: NodeJS.ProcessEnv = process.env, exists: (path: string) => boolean = existsSync): boolean {
  const paths = autostartPaths(platform, home, env);
  return !paths || exists(paths.file) || !!paths.vendor && exists(paths.vendor);
}

/** The `ollama` executable: PATH first, then the usual install locations (login services do not get the shell PATH). */
export function findOllama(platform: NodeJS.Platform, env: NodeJS.ProcessEnv = process.env, exists: (path: string) => boolean = existsSync): string | undefined {
  const name = platform === "win32" ? "ollama.exe" : "ollama";
  const known = platform === "darwin" ? ["/opt/homebrew/bin/ollama", "/usr/local/bin/ollama", "/Applications/Ollama.app/Contents/Resources/ollama"]
    : platform === "win32" ? [join(env.LOCALAPPDATA || "", "Programs", "Ollama", name)] : ["/usr/local/bin/ollama", "/usr/bin/ollama"];
  return [...(env.PATH ?? env.Path ?? "").split(platform === "win32" ? ";" : delimiter).filter(Boolean).map(dir => join(dir, name)), ...known].find(path => exists(path));
}

const xml = (text: string) => text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
/** The login item that runs `ollama serve` with OLLAMA_SERVE_ENV. */
export function autostartContent(platform: NodeJS.Platform, ollama: string): string {
  const env = Object.entries(OLLAMA_SERVE_ENV);
  if (platform === "darwin") return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>dev.hushavyr.ollama</string>
  <key>ProgramArguments</key><array><string>${xml(ollama)}</string><string>serve</string></array>
  <key>EnvironmentVariables</key><dict>${env.map(([k, v]) => `<key>${k}</key><string>${v}</string>`).join("")}</dict>
  <key>RunAtLoad</key><true/>
</dict>
</plist>
`;
  if (platform === "linux") return `[Unit]
Description=Ollama for Hushavyr (local only)
After=network-online.target

[Service]
ExecStart="${ollama}" serve
${env.map(([k, v]) => `Environment=${k}=${v}`).join("\n")}

[Install]
WantedBy=default.target
`;
  return env.map(([k, v]) => `CreateObject("WScript.Shell").Environment("Process")("${k}") = "${v}"`).join("\r\n") +
    `\r\nCreateObject("WScript.Shell").Run """${ollama.replace(/"/g, "\"\"")}"" serve", 0, False\r\n`;
}

/** What setup shows before it runs. */
export const autostartCommand = (platform: NodeJS.Platform): string =>
  (autostartPaths(platform)?.file.replace(homedir(), "~") ?? "") + " (ollama serve at login" + (platform === "linux" ? "; systemctl --user enable" : "") + ")";

const exec = (file: string, args: string[]): Promise<string | undefined> => new Promise(resolve =>
  execFile(file, args, {timeout: 15000, windowsHide: true}, (error, _stdout, stderr) => resolve(error ? (stderr || error.message).trim() : undefined)));

/** Writes the login item; it takes effect at the next login (the running server is left alone). Returns an error message, or undefined. */
export async function installAutostart(platform = process.platform): Promise<string | undefined> {
  const paths = autostartPaths(platform);
  if (!paths) return "starting Ollama at login is not supported on " + platform;
  const ollama = findOllama(platform);
  if (!ollama) return "the ollama executable was not found";
  try {
    await mkdir(dirname(paths.file), {recursive: true});
    await writeFile(paths.file, autostartContent(platform, ollama));
  } catch (error) {
    return "could not write " + paths.file + ": " + (error as Error).message;
  }
  if (platform === "linux") {
    const failed = await exec("systemctl", ["--user", "daemon-reload"]) ?? await exec("systemctl", ["--user", "enable", "hushavyr-ollama.service"]);
    if (failed) return "systemctl --user enable hushavyr-ollama.service failed: " + failed;
  }
  return undefined;
}
