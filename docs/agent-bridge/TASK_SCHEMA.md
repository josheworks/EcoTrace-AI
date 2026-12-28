# ADOMO Agent Bridge — Task Schema, State Machine & Operator Guide (Free v1)

This document complements [`FREE_BRIDGE_V1.md`](./FREE_BRIDGE_V1.md) with the concrete task schema, label state machine, CLI usage, and verified automation boundaries implemented in `tools/agent_bridge/`.

## 1. Honest Capability & Automation Boundary

- **Dry-run by default:** `tools.agent_bridge` defaults to read-only discovery, schema validation, worktree preflight, and `NoopExecutor` handoff output. No files are modified and no Antigravity process is started unless `--execute` is passed explicitly.
- **Post-execution Git diff scope enforcement:** Prompt instructions are advisory only. After any execution turn, `AgentBridgeWorker` inspects the real Git status and diff (`HEAD`, index, working tree, untracked files, renames, symlinks, and new commits against baseline `HEAD`) and transitions to `agent-blocked` if any out-of-scope or forbidden file was touched, without discarding evidence.
- **Fail-safe executor & risk safeguards:** Unhandled executor exceptions, missing `agy` binaries, missing `--execute` opt-in, and `high`-risk non-noop runs without `--allow-high-risk` are caught, redacted, and recorded as `agent-blocked`—never `agent-review`. Non-`plan` `agy` modes require `--sandbox` to remain enabled.
- **No embedded credentials or paid APIs:** Public GitHub issue discovery uses unauthenticated REST reads and respects `X-RateLimit-*` and `Retry-After` headers. The worker never embeds or reads PATs in source code, configs, or logs. Remote label changes and PR creation require existing authenticated Git/GitHub credentials outside this worker.
- **Antigravity CLI boundary (`agy` 1.6.4):** `AgyCliExecutor` wraps only verified flags observed from `/home/joe/.local/bin/agy --help`: `--print`, `--output-format json`, `--mode`, `--sandbox`, `--disable-slash-commands`, `--print-timeout`, and `--add-dir`. It requires an active local `agy login` session and is opt-in via `--execute --executor agy`.
- **ChatGPT reviewer boundary:** ChatGPT review remains **ChatGPT-session initiated** using ChatGPT's GitHub connector, not an unattended autonomous loop. `DisabledReviewerAdapter` defines the future planner/reviewer adapter interface and stays disabled by default with zero API calls or cost.

## 2. Required GitHub Issue Labels & State Machine

Every bridge issue must be `open` and carry:

1. `agent-bridge` (identifies the issue as belonging to ADOMO Agent Bridge)
2. Exactly **one** state label from:
   - `agent-ready` — approved and ready for local worker discovery/execution
   - `agent-running` — claimed by a local worker (`worker_id` + UTC timestamp)
   - `agent-review` — branch/tests complete and awaiting ChatGPT/human review
   - `agent-blocked` — validation failure, dirty worktree, or decision needed
   - `agent-done` — accepted and complete (terminal)

Allowed transitions enforced by `StateMachineTracker`:

```text
agent-ready   -> agent-running | agent-blocked
agent-running -> agent-review  | agent-blocked
agent-review  -> agent-done    | agent-running | agent-blocked
agent-blocked -> agent-ready   | agent-running
agent-done    -> (terminal)
```

Existence of an issue never implies approval; only `agent-bridge` + `agent-ready` + a valid bounded scope authorizes work.

## 3. Required Issue Body Schema

Task issues must use Markdown headings containing all required fields:

```markdown
## Goal and non-goals
- Goal: Implement the scoped helper under `tools/agent_bridge/`.
- Non-goals: Do not modify `ecotrace/` runtime or deployment files.

## Exact repository and target branch
- Repository: `josheworks/EcoTrace-AI`
- Target branch: `feat/adomo-agent-bridge-free`

## Allowed paths
- `tools/agent_bridge/**`
- `docs/agent-bridge/**`
- `tests/test_agent_bridge*.py`

## Forbidden paths
- `ecotrace/**`
- `Dockerfile`
- `render.yaml`

## Acceptance criteria
- Worker validates issue schema and refuses dirty worktrees.
- Unit and end-to-end tests pass.

## Required test commands
- `pytest tests/test_agent_bridge.py -v`

## Risk level
low

## Approval requirement
Human approval required before merging PRs, changing branches outside dedicated worktrees, or running remote write operations.

## Worker report format
Include exact commands, exit codes, changed files, commit SHA, and known gaps.
```

Separate headings (`## Goal`, `## Non-goals`, `## Repository`, `## Target branch`) are also accepted. Overly broad `Allowed paths` such as `*`, `**`, `.`, `/`, or conflicting allowed/forbidden patterns are rejected.

## 4. CLI Usage

Discover open `agent-bridge` + `agent-ready` issues:

```bash
python -m tools.agent_bridge --repo josheworks/EcoTrace-AI
```

Validate and dry-run a specific issue against a dedicated clean Git worktree:

```bash
python -m tools.agent_bridge \
  --repo josheworks/EcoTrace-AI \
  --issue 5 \
  --worktree /home/joe/Projects/EcoTrace-AI-agent-bridge \
  --branch feat/adomo-agent-bridge-free
```

Emit redacted JSON output instead of Markdown:

```bash
python -m tools.agent_bridge --repo josheworks/EcoTrace-AI --issue 5 --worktree . --json
```

Opt in to verified `agy --print` execution (safe `plan` mode by default):

```bash
python -m tools.agent_bridge \
  --repo josheworks/EcoTrace-AI \
  --issue 5 \
  --worktree /home/joe/Projects/EcoTrace-AI-agent-bridge \
  --execute \
  --executor agy \
  --agy-mode plan
```
