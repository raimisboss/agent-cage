# agent-cage

Local-first, zero-surveillance security boundary for AI coding agents and Model Context Protocol (MCP) servers.

Instead of watching developers and uploading prompts to a cloud dashboard, `agent-cage` removes the blast radius locally:

- **Secret-blind workspace wrapper (`agent-cage run`):** Wrap full AI coding CLIs (`claude`, `codex`, `gemini`, scripts) in macOS Seatbelt (`sandbox-exec`) or Linux `bubblewrap` (`bwrap`) with read/write access limited to `--workspace` while blocking `$HOME`, `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `.env*`, `.dev.vars` and host environment secrets.
- **Domain-bound outbound credential proxy (`--proxy-secret`):** Instead of putting real tokens inside the child process, `agent-cage` gives the child an opaque placeholder (`cage_tok_...`) and runs an authenticated local loopback proxy with an ephemeral in-memory per-run CA that swaps the real secret ONLY inside HTTPS headers bound to the allowlisted host — with SSRF private-IP blocking, no cross-host redirects, and response scrubbing. On macOS, combining `--no-net` + `--proxy-secret` locks all kernel egress strictly to the local proxy port.
- **Cryptographic MCP tool-schema pinning (rug-pull blocker):** Hashes every tool's full canonical JSON definition on `tools/list`. Silent mutations, duplicate tool shadowing, or covert prompt-injection payloads are blocked with a readable diff.
- **Tool-call policy:** Enforce `--allow-tool` and `--deny-tool` glob patterns on `tools/call` before requests reach the MCP server.
- **5-second local config auditor:** Run `agent-cage audit` to scan Claude Code, Cursor, Codex, VS Code and Antigravity configs plus repository ignore files for plaintext keys, unwrapped MCP servers and exposed `.env` files.
- **Zero telemetry, zero external dependencies:** Pure Go standard library, single static binary, 100% local execution.

## Quick start

```bash
# Build
go build -o bin/agent-cage ./cmd/agent-cage

# 1. Audit your current AI coding setup
./bin/agent-cage audit

# 2. Store a token in your OS keychain (never in mcp.json)
./bin/agent-cage secret set github-pat

# 3. Wrap an MCP server in your client config (.cursor/mcp.json, ~/.claude.json, etc.)
```

Example MCP config entry:

```json
{
  "mcpServers": {
    "github": {
      "command": "agent-cage",
      "args": [
        "wrap",
        "--name", "github",
        "--allow-dir", ".",
        "--secret", "GITHUB_TOKEN=github-pat",
        "--deny-tool", "delete_*",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-github"
      ]
    }
  }
}
```

## Commands

| Command | Purpose |
| --- | --- |
| `agent-cage run [flags] -- <cmd> [args...]` | Run a full coding agent CLI or script inside the secret-blind workspace sandbox and optional domain-bound credential proxy |
| `agent-cage wrap [flags] -- <cmd> [args...]` | Run an MCP STDIO server inside the OS sandbox, secret broker/proxy and JSON-RPC firewall |
| `agent-cage audit [--dir <path>] [--json]` | Scan local AI agent configs (Claude, Codex TOML, Cursor, VS Code, Antigravity, Gemini) and repo ignore files |
| `agent-cage secret set\|list\|delete <key>` | Manage secrets in macOS Keychain / Linux libsecret (no-echo TTY prompt) |
| `agent-cage pin list\|show\|reset <server>` | Inspect or reset pinned MCP tool-schema hashes |
| `agent-cage version` | Print version and platform sandbox capability |

## Sandbox guarantees and honest limits (v0.2)

- **macOS:** Uses `/usr/bin/sandbox-exec` (Seatbelt) with default-deny `$HOME` reads (allowing only `--workspace` / `--allow-dir` / `--allow-write`), Mach IPC blocks (`SecurityServer`, `launchservicesd`, `appleevents`), explicit denies for sensitive paths and `.env*` / `.dev.vars`, write restrictions to declared directories plus isolated per-run `TMPDIR`, and `--no-net` outbound + DNS blocking. When combined with `--proxy-secret`, `--no-net` permits loopback TCP solely to `agent-cage`'s local credential proxy port.
- **Linux:** Uses `bubblewrap` (`bwrap`) with isolated `$HOME` (`tmpfs`), `--unshare-pid --unshare-ipc --unshare-uts --cap-drop ALL`, explicit bind mounts, re-masked sensitive paths and `.env*` / `.dev.vars` files, and `--unshare-net` when `--no-net` is set. Because `--unshare-net` isolates loopback on Linux, `--no-net` cannot currently be combined with `--proxy-secret` on Linux (fails closed).
- **Architecture & threat model:** See [docs/V02_ARCHITECTURE.md](docs/V02_ARCHITECTURE.md).

## Development

```bash
go test -v -race ./...
go vet ./...
```
