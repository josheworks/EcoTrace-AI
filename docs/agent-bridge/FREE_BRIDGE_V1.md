# ADOMO Agent Bridge — Free v1

Status: design / implementation handoff  
Target: local development on Linux Mint; no paid API services  
Repository: `josheworks/EcoTrace-AI`

## 1. Goal

Reduce Joe's role to approving consequential decisions. Antigravity should execute scoped engineering tasks locally. GitHub is the durable coordination and storage layer. ChatGPT can inspect repository state, review diffs, and write task/review records through its connected GitHub integration.

## 2. Honest capability boundary

This free v1 does **not** provide an autonomous GPT runtime. A ChatGPT subscription does not expose this conversation as a free API endpoint or MCP server. Therefore:

- Antigravity can be automated as a local worker, subject to its supported CLI/agent interface.
- GitHub can store tasks, plans, execution reports, commits, and review feedback.
- ChatGPT can perform reviews when invoked in a ChatGPT session with the GitHub connector.
- A fully unattended GPT → Antigravity → GPT closed loop is out of scope until a supported GPT runtime is available.
- Do not substitute another model and label it GPT.

The design must remain modular so a GPT API/runtime can be added later without replacing the task protocol.

## 3. Components

1. **GitHub task ledger** — issues and pull requests are the durable queue and audit trail.
2. **Local bridge worker** — a small Python process on the developer machine. It watches for explicitly labelled tasks, fetches task metadata, and hands approved work to the supported Antigravity execution interface.
3. **Antigravity executor** — edits code in the existing local worktree, runs tests, and reports results as a branch/commit/PR.
4. **ChatGPT reviewer** — uses the GitHub connector to inspect task context, diffs, CI and test reports; posts review feedback when asked.
5. **Approval gate** — no merge, force-push, destructive database operation, secret rotation, infrastructure change, or production deploy without explicit human approval.

## 4. Queue protocol

Use GitHub Issues as the task queue. Required labels:

- `agent-bridge`: task belongs to the bridge.
- `agent-ready`: approved and ready for Antigravity execution.
- `agent-running`: worker has claimed the task.
- `agent-review`: implementation is ready for ChatGPT review.
- `agent-blocked`: needs a human decision or dependency.
- `agent-done`: accepted and complete.

Issue body must contain:

- Goal and non-goals
- Exact repository and target branch
- Allowed paths
- Forbidden paths
- Acceptance criteria
- Required test commands
- Risk level: low / medium / high
- Approval requirement
- Worker report format

A worker must never infer approval from the existence of an issue. Only `agent-ready` plus a clearly stated scope authorizes execution.

## 5. Worker safety rules

- Default to read-only discovery.
- Never run `git reset --hard`, force-push, delete branches, discard user changes, or clean untracked files.
- Never switch or modify unrelated worktrees.
- Do not read, print, upload, or commit secret values. Redact environment data.
- Never run migrations against production or touch production infrastructure.
- Do not merge PRs or deploy.
- Before editing, verify repository root, branch, HEAD, working-tree status, and allowed paths.
- If the working tree is dirty or branch/HEAD differs from the task preconditions, stop and report; do not stash automatically.
- Work in a dedicated branch/worktree and produce a PR for review.
- Run only task-specified tests plus relevant regression tests.
- Report exact commands, exit codes, changed files, commit SHA, and known gaps.

## 6. Required worker lifecycle

1. Discover an `agent-ready` issue.
2. Validate the task schema and safety preconditions.
3. Claim it using `agent-running`; record worker identity and timestamp.
4. Execute only the approved scope.
5. Run required checks.
6. Push a dedicated branch and open a PR; change status to `agent-review`.
7. Wait for review. Apply requested changes only within the approved scope.
8. Mark `agent-done` only after explicit acceptance; otherwise use `agent-blocked`.

## 7. First implementation milestone

Build and test the local worker without connecting it to a model API:

- Poll the public repository's GitHub Issues endpoint using unauthenticated read access where possible; respect rate limits.
- For write operations, use the existing local Git credential mechanism or an already-authorized GitHub MCP. Never embed a PAT in source, config, command history, or logs.
- Provide a dry-run mode by default.
- Add an explicit opt-in flag for execution.
- Keep the Antigravity invocation behind a small adapter. First inspect the installed Antigravity CLI / supported automation interface; do not guess executable names or fabricate commands.
- If no supported non-interactive Antigravity interface exists, stop at queue detection and print a safe handoff instruction rather than pretending execution occurred.

## 8. Definition of done for free v1

- Documented issue/task schema and label state machine.
- Worker can discover and validate tasks in dry-run mode.
- Worker detects dirty worktrees and refuses unsafe execution.
- Worker never invokes unknown Antigravity commands.
- Unit tests cover task validation, state transitions, dirty-worktree refusal, and secret redaction.
- End-to-end test uses a harmless test issue and a no-op executor.
- Documentation clearly states that GPT review remains ChatGPT-session initiated, not unattended.
- No paid API key, new subscription, or secret committed.

## 9. ADOMO CORE protection

The bridge work must not modify ADOMO application runtime, database schemas, security policy implementation, LOOM files, existing sprint worktrees, or deployment configuration. Keep all bridge code and documentation isolated under `tools/agent_bridge/` and `docs/agent-bridge/` unless a separate approval is given.

## 10. Future GPT runtime adapter

Define an interface for a future reviewer/planner adapter, but do not implement a paid API integration now. A future adapter must be explicitly configured, cost-capped, auditable, and disabled by default.
