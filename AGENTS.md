# agent-cage

Local-first, zero-surveillance security boundary for AI coding agents and Model Context Protocol (MCP) servers.

## Purpose & Architecture

- **Zero external Go dependencies:** Uses only the Go standard library so the binary builds fast, runs with near-zero startup latency and introduces no third-party supply-chain risk.
- **Native OS sandboxing (`internal/sandbox`):** Wraps MCP servers in macOS Seatbelt (`sandbox-exec`) or Linux `bubblewrap` (`bwrap`) with default-deny access to sensitive credential paths (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `.env*`, etc.) and clean environment scrubbing.
- **Keychain secret injection & response scrubbing (`internal/secrets`):** Loads runtime secrets from macOS Keychain (`security`) or Linux libsecret (`secret-tool`), injects them only into the wrapped child process and automatically redacts injected secrets (plus common credential patterns) from stdout/stderr before the LLM or coding client sees them.
- **Domain-bound credential proxy (`internal/credproxy`):** Keeps real API tokens completely outside child process memory by injecting opaque placeholders (`cage_tok_...`) into the child environment and substituting real secrets only inside HTTPS headers targeting explicitly allowlisted hosts via a local authenticated loopback proxy and ephemeral in-memory per-run CA.
- **MCP JSON-RPC firewall & rug-pull pinning (`internal/mcp`, `internal/pin`):** Intercepts `tools/list` and `tools/call` over `STDIO`, computes canonical SHA-256 hashes of tool schemas, blocks silent tool-description mutations ("rug pulls") with a readable diff, detects tool-poisoning payloads and enforces `--allow-tool` / `--deny-tool` rules.
- **Local config auditor (`internal/auditcfg`):** Scans local AI coding client configs (Claude Code, Cursor, Codex, VS Code, Antigravity) and repository ignore files for plaintext secrets, unwrapped MCP servers and exposed `.env` files.
- **Local audit log (`internal/auditlog`):** Writes structured local JSONL events with zero telemetry and never logs raw secret values.

## Project Layout

- `cmd/agent-cage/main.go` – CLI entrypoint (`run`, `wrap`, `audit`, `pin`, `secret`, `version`)
- `internal/sandbox/` – macOS Seatbelt and Linux `bubblewrap` process isolation + environment scrubber
- `internal/credproxy/` – Local authenticated domain-bound HTTPS/reverse credential proxy + ephemeral in-memory CA + SSRF guard
- `internal/secrets/` – OS keychain secret store adapter and streaming secret redactor
- `internal/pin/` – Canonical SHA-256 MCP tool-schema pinning, diffing and poisoning heuristics
- `internal/mcp/` – Transparent JSON-RPC 2.0 `STDIO` MCP proxy enforcing pins, tool policy and output redaction
- `internal/auditcfg/` – Local AI coding agent config and ignore-file security auditor
- `internal/auditlog/` – Local-only JSONL audit event writer (zero telemetry)

## Commands

- **Run tests:** `go test -v -race ./...`
- **Build binary:** `go build -o bin/agent-cage ./cmd/agent-cage`
- **Install locally:** `go install ./cmd/agent-cage`
- **Verify formatting & vet:** `gofmt -l . && go vet ./...`

## Guidelines

- Never add network telemetry, analytics or cloud phone-home behaviour.
- Never log raw secret values to stdout, stderr or the audit log.
- Preserve deterministic, verifiable security boundaries; clearly document OS sandbox guarantees and limitations.

<!-- BEGIN agent-config:common (generated from raimisboss/agent-config shared/common.md; edit it there and run scripts/sync.mjs) -->
## Shared rules for Raimis's repositories

These apply in every repository listed in `raimisboss/agent-config`. If this file's own rules are stricter, they win.

- **Approval:** work on a branch and open a pull request. Never push to `main` or `master`, deploy, write to production data, publish, tag or release without Raimis's explicit approval for that action.
- **Facts:** never invent facts, figures, clients, testimonials, results, citations or test outcomes. Say what you checked and what you did not.
- **Language:** write English prose, documentation, commit messages and pull requests in British English (`-ise`), following [raimisboss/ai-writing-rules](https://github.com/raimisboss/ai-writing-rules). Keep code identifiers, quotations and interface labels exact.
- **Weekly site index check (Raimis, 30 December 2026):** every Monday, for each repository with a website, check that the sitemap's pages and dates, the `llms` files and the agent rule files match what is on `main`. Report gaps and propose the fix. Change nothing without Raimis's approval.
- **Connected places (Raimis, 30 December 2026):** when something changes or is removed, update everything connected to it in the same task without being reminded: rule files, `llms` files, sitemap dates, tests, drafts, open branches, notes and search engine requests. Report any place you couldn't check. Merging, deploying, publishing and sending search engine requests still need approval: ask for them together.
- **Rule size (Raimis, 1 January 2027):** keep `AGENTS.md` under 250 lines and check with `wc -l` before committing a rule change. Before adding a rule, tighten or replace an existing one where you can. Put anything for one technology, folder or occasional task in `.agents/rules/<topic>.md`, with a one-line pointer. When asked to audit the rules, aim for under 200 lines and propose cutting any that are repeated, vague, too specific or already enforced by checks. Raimis approves deletions.
<!-- END agent-config:common -->

<!-- BEGIN agent-config:changelog-releases (generated from raimisboss/agent-config shared/changelog-releases.md; edit it there and run scripts/sync.mjs) -->
## Changelog and releases

- Every user-visible change (feature, fix, breaking change, security fix) gets an entry under `## [Unreleased]` in `CHANGELOG.md` in the same pull request. Follow Keep a Changelog and Semantic Versioning.
- A release moves the Unreleased entries under `## [x.y.z] - YYYY-MM-DD`, updates the version in the code and README, tags `vX.Y.Z` and publishes a GitHub release whose notes are that changelog section. Tags and releases need Raimis's approval.
- **Security fixes (Raimis, 31 December 2026):** in a public repository, keep a security fix and its details local until Raimis approves the release. Test which released versions are affected and prepare a private draft advisory. Then push, merge and tag in one sitting, and publish the advisory once the release is out.
- **After a release (Raimis, 31 December 2026):** download the published files, check them against the checksums and run one. Include known limits in the release notes. Then ask about upgrading the Mac.
- The README holds the public facts: what the product does, how to install it and the current version.
- raimisboss.com reads this changelog, the releases and the README weekly and updates its product page itself. Do not edit the website, prices or sales copy from this repository.
<!-- END agent-config:changelog-releases -->

<!-- BEGIN agent-config:how-to-work (generated from raimisboss/agent-config shared/how-to-work.md; edit it there and run scripts/sync.mjs) -->
## How to work

- **Before building or fixing software, read `.agents/rules/build-workflow.md` and follow it** (Raimis, 1 January 2027).
- **Routine work:** for a clear, low-risk fix, make the smallest complete change, verify it and run the checks. Then stop: no research, extra agents, planning documents or unrelated improvements.
- **Performance work:** measure first and show where the time goes. Compare old and new on the same baseline.
- Confirm that the faster version drops no data and passes the same checks.
- **"Evaluate" or "review"** means findings, evidence and a recommendation. Edit only if also asked to.
- **Parallel work:** one writer per file; agree a handover before editing another agent's file.
- **Report:** lead with the result. Name the checks run and anything failed, skipped, pending or unmet. For an implementation task, cover where they apply: changes made, branch and pull request, commit SHA, checks, Codex review status and findings, outstanding issues, deployment and live verification, and decisions Raimis needs to make (Raimis, 21 December 2026).
- **Updates:** write for someone who hasn't seen the files or logs. State any assumption that affects the decision.
- Don't call a metric good or bad until you have checked what caused it.

### Reviews

Codex review status: **manual, through the Codex CLI** (Raimis, 21 December 2026). Automatic Codex review isn't switched on. When Raimis asks, Claude runs a review-only Codex review with the local Codex CLI (`codex exec`, writing only to a scratch folder) and records the findings on the pull request. Otherwise skip the Codex steps below and say in the pull request that no Codex review ran.

- A model never reviews its own work. Codex reviews Claude's work when Raimis asks; Codex or Jules work gets a Claude review. Larger or high-risk changes also get the independent check in step 6 of the build workflow before release, without being asked.
- **Roles and prompt:** read `.agents/rules/review-prompt.md` before reviewing code or asking for a review (Raimis, 1 January 2027).
- **Review brief:** give Codex the requirement, exact commit, diff and test results, marked as claims to check. Ask it to list what it declined to judge, what it could not verify, and any gaps in the requirement as questions.
- **Deeper review** for sensitive data, broad effects or when asked, judged by what could break: a different model in a fresh, read-only session gets the requirement, diff and test results, not your reasoning. No reviewer available: mark it pending in the pull request.
- Report review findings to Raimis before changing anything because of them (Raimis, 31 December 2026).
- Check each finding against the files. Fix every P0 or P1 or say on the pull request why not.
- Never say a Codex review ran unless it did. After 2 to 3 rounds on the same change, stop and report any unresolved findings to Raimis for a decision (Raimis, 21 December 2026).
- A standing-approval merge waits up to 30 minutes for Codex. No review, or a pending deeper review, means no merge: tell Raimis.
- Jules builds only from issues Raimis labelled for it; its pull requests need Raimis's yes.

### Improvement loop (only when Raimis starts it by name)

- First agree one component and 3 to 7 pass/fail criteria (no scores); record them in the pull request.
- Each round fixes the most important failing criterion only, keeps the checks passing and breaks nothing, or is reverted.
- The judge is another model or a fresh session without the builder's reasoning; it reports pass or fail per criterion.
- Stop when all pass, after a round with no new pass, or after 3 rounds. Leftover gaps go in the pull request.

## Code Review Rules

Flag these as P1. They add to this file's own rules.

- **Secrets:** a token, key, password, `.env*` or `.dev.vars*` file, or a private draft is committed, logged or sent in an error message.
- **Invented facts:** a figure, client, testimonial, result, citation or test outcome with no source in the repository or the pull request.
- **Approval gates:** automation that deploys, publishes, tags, releases, sends email or writes to production data with no step where Raimis approves it.
- **Weakened checks:** a test or check skipped, deleted or loosened so that it passes.
<!-- END agent-config:how-to-work -->
