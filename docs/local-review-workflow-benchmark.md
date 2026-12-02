# Local Git diff review benchmark

Compare Hushavyr with [Ollama Code Review](https://marketplace.visualstudio.com/items?itemName=VinhNguyen-Vincent.ollama-code-review) on their shared local review workflow. For an independent reference, run the fixture tests and record the actual behavior. Treat this single public fixture as a reproducibility check. Use independently authored held-out diffs before publishing comparative accuracy.

1. Use the [rounding lab](first-local-review.md) to create the regression. Stage only `price.cjs` with `git add price.cjs`. Record `git diff --cached -- price.cjs` and both test outcomes. Run **Ollama: Review Staged Changes** and **Hushavyr: Review Uncommitted Changes (Local AI)** with the staged patch as the only workspace edit. Verify both tools receive the same patch scope before counting a run. Before preparing the clean control, restore the baseline with `git restore --source=HEAD --staged --worktree -- price.cjs` in the disposable lab, then stage the clean edit the same way.
2. Run each extension in a separate clean VS Code profile with only that extension enabled. Record OS, VS Code version, extension version, hardware, Ollama version, the exact local model and model ID from `ollama list`. Match the model, available context and settings where supported. Record any differences. If a tool cannot review the same diff scope, report that workflow as unsupported.
3. On the same machine, alternate which tool goes first. Warm the model once, then run each reviewer three times on the unchanged fixture and three times on the restored baseline with an equivalent clean refactor. Use `Math.round(cents * quantity)` as the clean edit and verify its tests pass. Start each attempt with a new review session. Measure from invoking review to the completed output. Record timeouts and setup failures.
4. Save the raw review text and timings. Count a hit when the tool identifies the rounding regression and cites the relevant change. Record incorrect flags, repeated findings, invalid line references, and inconclusive runs. Record clean controls separately. Publish median elapsed seconds and trial counts with the raw observations.

| Tool and version | Fixture | Trial | Seconds | Hit | Incorrect findings | Outcome |
|---|---|---:|---:|---|---:|---|
|  | regression or clean control |  |  |  |  |  |

The existing [model benchmark](review-benchmark.md) measures a different question with its own inputs and scoring. This workflow benchmark records the behavior of each editor extension, including any built-in review steps. No head-to-head scores have been collected here.
