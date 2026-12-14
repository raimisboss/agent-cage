# agent-cage

Local-first, zero-surveillance security boundary for AI coding agents and Model Context Protocol (MCP) servers.

Instead of watching developers and uploading prompts to a cloud dashboard, `agent-cage` removes the blast radius locally:

- **Native OS sandboxing:** Runs local STDIO MCP servers inside macOS Seatbelt (`sandbox-exec`) or Linux `bubblewrap` (`bwrap`), blocking reads to `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `.env*` and other credential paths while scrubbing host environment variables.
- **Keychain secret injection and secret-blind output:** Injects API tokens at runtime from macOS Keychain or Linux `secret-tool` so plaintext keys never sit in `.cursor/mcp.json` or `~/.claude.json` – and automatically redacts injected secrets and high-risk token patterns from MCP responses before the coding agent sees them.
- **Cryptographic MCP tool-schema pinning (rug-pull blocker):** Hashes every tool's name, description and `inputSchema` on `tools/list`. Silent description mutations or covert prompt-injection payloads are blocked with a readable diff.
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
| `agent-cage wrap [flags] -- <cmd> [args...]` | Run an MCP STDIO server inside the OS sandbox, secret broker and JSON-RPC firewall |
| `agent-cage audit [--dir <path>] [--json]` | Scan local AI agent configs and repo ignore files for plaintext secrets and unwrapped servers |
| `agent-cage secret set\|list\|delete <key>` | Manage secrets in macOS Keychain / Linux libsecret |
| `agent-cage pin list\|show\|reset <server>` | Inspect or reset pinned MCP tool-schema hashes |
| `agent-cage version` | Print version and platform sandbox capability |

## Sandbox guarantees and honest limits (v0.1)

- **macOS:** Uses `/usr/bin/sandbox-exec` (Seatbelt) with explicit deny rules for sensitive credential paths (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.config/gh`, `~/.docker`, `~/.netrc`, `~/.npmrc`, `~/.pypirc`, `.env` files), write restrictions to declared directories plus temp space, and `--no-net` outbound network blocking when requested. Note: macOS Seatbelt does not enforce domain-name allowlisting on outbound TLS connections; v0.1 supports full network allow or `--no-net` deny, while domain-bound outbound injection arrives in v0.2.
- **Linux:** Uses `bubblewrap` (`bwrap`) with isolated home directory, read-only system mounts, explicit `--allow-dir` / `--allow-write` bind mounts and `--unshare-net` when `--no-net` is set.
- **Environment hygiene:** Host environment variables are stripped by default; only minimal system variables plus explicit `--pass-env` and `--secret` values reach the child process.

## Development

```bash
go test -v -race ./...
go vet ./...
```
