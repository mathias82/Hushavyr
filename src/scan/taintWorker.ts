import {parentPort} from "node:worker_threads";
import {initJavaParser, taintFlows, TaintFile, TaintRules} from "./taint";

// Runs the cross-file analysis off the extension host thread; one request at a time, answered with its id.
parentPort?.on("message", async ({id, files, rules}: {id: number; files: TaintFile[]; rules?: TaintRules}) => {
  try {
    await initJavaParser();
    parentPort?.postMessage({id, flows: taintFlows(files, rules)});
  } catch (error) {
    parentPort?.postMessage({id, error: String(error)});
  }
});
