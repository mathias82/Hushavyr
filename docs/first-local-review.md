# Review uncommitted changes with Ollama in VS Code

Use a tiny JavaScript diff to try local AI code review before a commit. You need Git, Node.js, VS Code and [Hushavyr](https://marketplace.visualstudio.com/items?itemName=mathias82.hushavyr). Run **Hushavyr: Setup** from the Command Palette, review the proposed steps and select a local Ollama model. Setup may download several GB. Use a disposable folder outside any existing repository.

## Reproduce a rounding regression

In a POSIX shell, run:

```sh
mkdir hushavyr-review-lab
cd hushavyr-review-lab
git init -q
cat > price.cjs <<'EOF'
module.exports = (quantity, cents) => Math.round(quantity * cents);
EOF
cat > check.cjs <<'EOF'
const assert = require('node:assert/strict');
const total = require('./price.cjs');
assert.equal(total(3, 10.2), 31);
EOF
node check.cjs
git add price.cjs check.cjs
git -c user.name="Hushavyr Demo" -c user.email="demo@example.invalid" commit -qm "Add price calculation"
cat > price.cjs <<'EOF'
module.exports = (quantity, cents) => Math.floor(quantity * cents);
EOF
git diff -- price.cjs
node check.cjs
```

The first test passes and the second fails with actual value 30 and expected value 31. Open this folder in VS Code and run **Hushavyr: Review Uncommitted Changes (Local AI)**. Check whether the review identifies the changed rounding behavior and cites the changed line. Output depends on the model. If the review misses it, open `price.cjs` and compare **Hushavyr: Review Current File (Local AI)** against the test. Restore the baseline with `git restore -- price.cjs` and rerun `node check.cjs`.

If no model responds, check `ollama list` and confirm your configured model is installed and the local Ollama service is running. Leave cloud escalation off for this exercise.

# Find hardcoded secrets in VS Code without an AI model

Open a new disposable folder in VS Code. Save the following in `settings.py`:

```python
password = "demo-only-never-a-real-credential"
```

Run **Hushavyr: Find Hardcoded Secrets** in the Command Palette and check the file and line reported. Replace the literal with an environment lookup and rerun:

```python
import os

password = os.environ["DEMO_PASSWORD"]
```

The replacement removes the literal from the example. The scanner can flag other files in the workspace, so keep the lab isolated. For Git history, the separate **Hushavyr: Find Secrets in Git History (Gitleaks)** command requires Gitleaks and a Git repository.

## Share your first-run results

Open a [GitHub issue](https://github.com/mathias82/Hushavyr/issues/new) if you tried either exercise. Include your OS, extension and model versions if applicable, the command you used, and where you got stuck or what the review missed. Use the public fixture and redact logs before sharing.
