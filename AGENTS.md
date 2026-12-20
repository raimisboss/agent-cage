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
<!-- END agent-config:common -->

<!-- BEGIN agent-config:changelog-releases (generated from raimisboss/agent-config shared/changelog-releases.md; edit it there and run scripts/sync.mjs) -->
## Changelog and releases

- Every user-visible change (feature, fix, breaking change, security fix) gets an entry under `## [Unreleased]` in `CHANGELOG.md` in the same pull request. Follow Keep a Changelog and Semantic Versioning.
- A release moves the Unreleased entries under `## [x.y.z] - YYYY-MM-DD`, updates the version in the code and README, tags `vX.Y.Z` and publishes a GitHub release whose notes are that changelog section. Tags and releases need Raimis's approval.
- The README holds the public facts: what the product does, how to install it and the current version.
- raimisboss.com reads this changelog, the releases and the README weekly and updates its product page itself. Do not edit the website, prices or sales copy from this repository.
<!-- END agent-config:changelog-releases -->

<!-- BEGIN agent-config:improvement-loop (generated from raimisboss/agent-config shared/improvement-loop.md; edit it there and run scripts/sync.mjs) -->
## Improvement loop (optional)

Run this only when Raimis starts it by name ("run the improvement loop on X"). It isn't the default way of working.

- **Before round 1:** agree with Raimis on one component (a page, a module, a document) and 3 to 7 pass/fail criteria that a person can check. Record them in the pull request description. If they're missing or unclear, stop and ask. No numeric scores.
- **Hard gates:** every round keeps this repository's checks passing and breaks nothing that passed before. A round that fails a gate is reverted, not shipped.
- **One change per round:** fix the most important failing criterion and change nothing outside it.
- **Builder and judge:** the agent that made a change never judges it. The judge is a different model, or at least a fresh session that sees the criteria and the result but not the builder's reasoning. It reports pass or fail per criterion and names the next gap.
- **Stop** when every criterion passes, after 3 rounds in a row that turn no criterion from fail to pass, or after 5 rounds, whichever comes first.
- **Leftover gaps** go in the pull request description. No separate backlog file.
<!-- END agent-config:improvement-loop -->

<!-- BEGIN agent-config:code-review (generated from raimisboss/agent-config shared/code-review.md; edit it there and run scripts/sync.mjs) -->
## Pull request reviews

Codex review status: **not switched on yet** (20 December 2026). Until Raimis confirms the ChatGPT Codex Connector app is installed and automatic review is on, and this line says so, skip the asking and waiting steps below and say in the pull request that no Codex review ran.

- **Builder and reviewer:** a model never reviews its own pull request. Claude builds and Codex reviews. A pull request built by Codex or Jules gets a Claude review instead.
- **Ask:** when an agent marks a pull request ready for review, it comments `@codex review`.
- **Before merging:** an agent that may merge under Raimis's standing approval waits up to 30 minutes for the Codex review. It fixes every P0 or P1 finding or replies on the pull request saying why not, after checking each claim against the files. No review within 30 minutes means no merge: tell Raimis instead.
- **Jules:** Jules builds only from GitHub issues Raimis has labelled for it. Its pull requests count as code changes and need Raimis's explicit yes before merging.

## Code Review Rules

Flag these as P1. They add to this file's own rules.

- **Secrets:** a token, key, password, `.env*` or `.dev.vars*` file, or a private draft is committed, logged or sent in an error message.
- **Invented facts:** a figure, client, testimonial, result, citation or test outcome with no source in the repository or the pull request.
- **Approval gates:** automation that deploys, publishes, tags, releases, sends email or writes to production data with no step where Raimis approves it.
- **Weakened checks:** a test or check skipped, deleted or loosened so that it passes.
<!-- END agent-config:code-review -->
