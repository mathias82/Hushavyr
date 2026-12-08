/**
 * Native Herdr agent reporting (https://herdr.dev/tui/docs/add-herdr-support/).
 * Inside a Herdr pane the terminal session reports idle, working and blocked, and releases the pane on exit.
 * Reports carry only a fixed state and a fixed message: never source code, file names, prompts or answers.
 * Everything is best effort and never waits on Herdr for longer than a short timeout; outside Herdr it does nothing.
 */
import {spawn} from "node:child_process";

export type HerdrState = "idle" | "working" | "blocked";
export const HERDR_SOURCE = "hushavyr";
export const HERDR_AGENT = "hushavyr";

/** Starts the Herdr CLI with these arguments and resolves when it ended or timed out; never rejects. */
export type HerdrRun = (bin: string, args: string[], timeoutMs: number) => Promise<void>;

export const runHerdr: HerdrRun = (bin, args, timeoutMs) => new Promise<void>(resolve => {
  try {
    const child = spawn(bin, args, {stdio: "ignore", windowsHide: true, shell: false});
    const timer = setTimeout(() => { child.kill(); resolve(); }, timeoutMs);
    timer.unref();
    const done = () => { clearTimeout(timer); resolve(); };
    child.on("error", done);
    child.on("close", done);
  } catch { resolve(); }
});

/** Why the user is needed, from the question text. The question itself (which may name files) is never sent. */
export function blockedMessage(question: string): string {
  if (/send exactly this text|ask github copilot|\/escalate|cloud/i.test(question)) return "Hushavyr needs your approval to send a pseudonymized fragment to GitHub Copilot";
  if (/apply|patch|change/i.test(question)) return "Hushavyr needs your approval to change your code";
  if (/\bpush\b|branch|commit/i.test(question)) return "Hushavyr needs your approval for a git action";
  if (/run .*(test|container)|execute code/i.test(question)) return "Hushavyr needs your approval to run tests";
  return "Hushavyr needs your answer";
}

/** Writes an escape sequence to the terminal when it is a real one; the Herdr app reads it from the screen stream. */
export const writeTerminal = (text: string): void => { if (process.stdout.isTTY) process.stdout.write(text); };

/** Herdr app status line (OSC 7501, the Program Status Protocol): a state and the agent's name, nothing else. */
export const osc7501 = (state: HerdrState | "clear"): string => "\x1b]7501;state=" + state + (state === "clear" ? "" : ":app=" + HERDR_AGENT) + "\x1b\\";

export class HerdrReporter {
  private readonly app: boolean;
  private readonly bin: string;
  private readonly pane: string;
  private readonly on: boolean;
  private seq = 0;
  private current?: HerdrState;
  private inFlight?: Promise<void>;
  private pending?: string[];
  private released = false;

  constructor(env: NodeJS.ProcessEnv = process.env, private readonly run: HerdrRun = runHerdr, private readonly now: () => number = Date.now, private readonly timeoutMs = 1500, private readonly write: (text: string) => void = writeTerminal) {
    this.bin = env.HERDR_BIN_PATH ?? "";
    this.pane = env.HERDR_PANE_ID ?? "";
    // HUSHAVYR_HERDR=off lets a user opt out even inside a Herdr pane.
    const optOut = /^(0|off|false|no)$/i.test(env.HUSHAVYR_HERDR ?? "");
    this.on = env.HERDR_ENV === "1" && !!this.bin && !!this.pane && !optOut;
    // The Herdr app (herdr-core) sets HC_TERMINAL_ID and reads status from OSC 7501 instead of the CLI.
    this.app = !this.on && !!env.HC_TERMINAL_ID && !optOut;
  }

  get enabled(): boolean { return this.on || this.app; }

  /** Reports a state when it changed (or its message did); fire and forget. */
  state(state: HerdrState, message?: string): void {
    if (this.app) {
      if (!this.released && (state !== this.current || state === "blocked")) { this.current = state; this.write(osc7501(state)); }
      return;
    }
    if (!this.on || this.released) return;
    if (state === this.current && state !== "blocked") return;
    this.current = state;
    this.send(["report-agent", this.pane, "--source", HERDR_SOURCE, "--agent", HERDR_AGENT, "--state", state, "--seq", String(this.nextSeq()),
      ...(message && state === "blocked" ? ["--message", message] : [])]);
  }

  /** Releases the pane once, when the user really quits. Waits at most the timeout. */
  async release(): Promise<void> {
    if (this.app) {
      if (!this.released) { this.released = true; this.write(osc7501("clear")); }
      return;
    }
    if (!this.on || this.released) return;
    this.released = true;
    this.pending = undefined;
    await this.inFlight;
    await this.run(this.bin, ["pane", "release-agent", this.pane, "--source", HERDR_SOURCE, "--agent", HERDR_AGENT, "--seq", String(this.nextSeq())], this.timeoutMs).catch(() => undefined);
  }

  // Increases on every report, across sessions: a clock value, bumped when two reports share a millisecond.
  private nextSeq(): number { this.seq = Math.max(this.seq + 1, this.now()); return this.seq; }

  /** One report at a time; while one is running only the newest waiting report is kept. */
  private send(args: string[]): void {
    const full = ["pane", ...args];
    if (this.inFlight) { this.pending = full; return; }
    this.inFlight = this.run(this.bin, full, this.timeoutMs).catch(() => undefined).then(() => {
      this.inFlight = undefined;
      const next = this.pending;
      this.pending = undefined;
      if (next && !this.released) this.send(next.slice(1));
    });
  }
}
