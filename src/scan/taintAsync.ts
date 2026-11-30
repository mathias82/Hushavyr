import {Worker} from "node:worker_threads";
import {join} from "node:path";
import type {TaintFile, TaintFlow, TaintRules} from "./taint";

// One long-lived worker keeps the parse cache between scans; cancelling terminates it and the next scan starts a new one.
let worker: Worker | undefined;
let nextId = 0;
let pending = 0;

/** taintFlows in a worker thread, so a large workspace does not freeze VS Code; resolves [] when cancelled. */
export function taintFlowsAsync(files: readonly TaintFile[], rules: TaintRules | undefined, signal?: AbortSignal): Promise<TaintFlow[]> {
  if (signal?.aborted) return Promise.resolve([]);
  const w = worker ??= new Worker(join(__dirname, "taintWorker.js"));
  // Referenced only while busy: an idle worker must not keep the process alive.
  if (pending++ === 0) w.ref();
  const id = ++nextId;
  return new Promise((resolve, reject) => {
    const finish = () => { if (--pending === 0) w.unref(); w.off("message", onMessage); w.off("error", onError); w.off("exit", onExit); signal?.removeEventListener("abort", onAbort); };
    const onMessage = (m: {id: number; flows?: TaintFlow[]; error?: string}) => {
      if (m.id !== id) return;
      finish();
      if (m.error !== undefined) reject(new Error(m.error)); else resolve(m.flows ?? []);
    };
    const onError = (error: Error) => { finish(); if (worker === w) worker = undefined; reject(error); };
    const onExit = () => { finish(); if (worker === w) worker = undefined; if (signal?.aborted) resolve([]); else reject(new Error("Data-flow worker stopped")); };
    // Another scan may share the worker: stop it only when this was its last request.
    const onAbort = () => { finish(); resolve([]); if (pending === 0) { if (worker === w) worker = undefined; void w.terminate(); } };
    w.on("message", onMessage);
    w.on("error", onError);
    w.on("exit", onExit);
    signal?.addEventListener("abort", onAbort, {once: true});
    w.postMessage({id, files, rules});
  });
}
