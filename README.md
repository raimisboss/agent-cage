# agent-cage

A local security boundary for AI coding agents and Model Context Protocol (MCP) servers. Free and MIT-licensed: one static Go binary for macOS and Linux, with no telemetry. Current version: v0.4.2.

An AI coding agent runs with your permissions. It can read your `.env` files and SSH keys, use your tokens and connect to any host. A rule in `CLAUDE.md` or `AGENTS.md` asks it not to. `agent-cage` has the operating system block reads of those files and, with `--no-net`, direct network connections. It runs on your machine and doesn't send prompts or logs anywhere.

## What sets it apart

- **Find what's already exposed (`agent-cage audit`).** Scans the agent and MCP configs of Claude Code, Codex, Cursor, VS Code, Antigravity and Gemini CLI, plus repository ignore files, for plaintext keys in MCP server entries, local MCP servers not wrapped by `agent-cage` and `.env` files in the project's top folder when no AI-tool ignore file (`.cursorignore`, `.claudeignore` or `.aiignore`) exists or one of them doesn't mention `.env`. This is a basic text check: it doesn't test whether the patterns work, and it doesn't check `.gitignore`.
- **The agent gets a placeholder, not the real token (`--proxy-secret`).** The agent sees an opaque `cage_tok_...` value. When a request to the host you name carries that placeholder in an authentication header, a local proxy swaps in the real token, read from the OS keychain or an environment variable you choose. It refuses hosts you haven't allowed. On macOS, add `--no-net` so the agent can't bypass the proxy; on Linux the two can't be combined yet, so a program that ignores the proxy settings can still connect directly.
- **MCP tool definitions are pinned (`agent-cage wrap`).** Each tool's full definition, after secrets are redacted, is hashed the first time a server lists it. A later change to a description (a "rug pull"), two tools with the same name in one server's list, or a known prompt-injection pattern is blocked with a readable explanation.

For the wider checklist, from narrowing tokens to protecting `main`, see the guide [How to give AI coding tools access safely](https://raimisboss.com/writing/ai-coding-tools-access/).

## Also included

- **Secret-blind workspace (`agent-cage run`):** runs a whole coding CLI (`claude`, `codex`, `gemini` or a script) in macOS Seatbelt (`sandbox-exec`) or Linux `bubblewrap` (`bwrap`), with writes limited to `--workspace`, temporary files and any folder you add with `--allow-write`. The rest of `$HOME` (including `~/.ssh`, `~/.aws`, `~/.gnupg` and `~/.kube`), `.dev.vars`, host environment secrets and files whose names start with `.env` are blocked. That includes `.envrc`, `.env-production` and templates such as `.env.example`; on Linux, [some limits apply](#sandbox-guarantees-and-honest-limits-v04). On macOS, files outside `$HOME` stay readable, and `--no-net` with `--proxy-secret` limits all outbound connections to the local proxy.
- **Credential proxy details:** an authenticated loopback proxy with a per-run certificate authority whose private key stays in memory, private-IP (SSRF) blocking, no cross-host redirects and secrets scrubbed from the first 16 MiB of each response.
- **Tool-call policy:** `--allow-tool` and `--deny-tool` glob patterns are checked on `tools/call` before a request reaches the MCP server.
- **Local only:** no third-party Go dependencies and no telemetry. On Linux it needs `bubblewrap` (`bwrap`), and `secret-tool` (libsecret) for keychain storage. Events go to a local JSONL log, which can contain sensitive data, such as the names of hosts and tools the agent used and the text of a changed tool definition. For a failed proxy request, the log leaves out the path and query string of the URL. For proxy requests in that log, `blocked` means `agent-cage` refused the request, and `error` means a request it allowed failed, for example because the network was down.

## Install

```bash
# Install with Go 1.24+ (update Go first: this builds with the version you have, and older ones have known vulnerabilities)
go install github.com/raimisboss/agent-cage/cmd/agent-cage@latest

# If your terminal says "command not found: agent-cage", add Go's install folder to your PATH (zsh, the macOS default)
echo 'export PATH="$HOME/go/bin:$PATH"' >> ~/.zshrc && source ~/.zshrc

# Or download a prebuilt static binary (macOS 12 or later arm64/amd64, Linux amd64/arm64)
# https://github.com/raimisboss/agent-cage/releases/latest
```

## Quick start

This runs Claude Code on macOS with a Pro, Max, Ultra, Team or Enterprise plan. It hasn't been tested on Linux. Run the commands one at a time, because several wait for your input.

Before you start:

- **Claude Code installation:** use the native version. An npm installation inside your home folder may not start, because the sandbox blocks the files it needs to read.
- **GitHub token:** create a [fine-grained token](https://github.com/settings/personal-access-tokens) limited to the repositories and permissions the agent needs. If you don't need GitHub access, leave out `agent-cage secret set github-pat` and the `--proxy-secret` line.
- **`~/.gitconfig`:** Git needs to read this file in the sandbox, so Claude Code can read it too. Check that it contains no passwords or tokens.

```bash
# 1. Audit your current AI coding setup in 5 seconds
agent-cage audit

# 2. Create a one-year Claude token, then store it and a GitHub token in your OS keychain.
#    The prompt hides what you type. If you can see it, press Ctrl+C and stop
claude setup-token
agent-cage secret set claude-token
agent-cage secret set github-pat

# 3. Give the sandboxed Claude Code its own settings folder. Sign in once, then type /exit
export CLAUDE_CONFIG_DIR="$HOME/.claude-cage" CLAUDE_CODE_TMPDIR="$HOME/.claude-cage"
mkdir -p "$CLAUDE_CONFIG_DIR"
claude

# 4. In your project folder and the same terminal, run Claude Code in the sandbox
agent-cage run \
  --workspace . \
  --no-net \
  --allow-write "$CLAUDE_CONFIG_DIR" \
  --allow-dir "$HOME/.gitconfig" \
  --pass-env CLAUDE_CONFIG_DIR \
  --pass-env CLAUDE_CODE_TMPDIR \
  --secret CLAUDE_CODE_OAUTH_TOKEN=claude-token \
  --allow-host api.anthropic.com \
  --proxy-secret GITHUB_TOKEN=github-pat@api.github.com \
  --allow-host registry.npmjs.org \
  -- claude
```

- **Separate settings folder:** the sandbox blocks `~/.claude`, so your usual Claude Code settings don't apply here.
- **Claude's own token:** Claude Code holds the real one, because `--secret` passes it in. The GitHub token stays a placeholder. Don't use `--proxy-secret` for the Claude token: the proxy holds back each response until it's complete (or reaches 16 MiB) and stops requests after two minutes. The command above avoids both limits for Claude.
- **"Unable to connect to Anthropic services":** if the message names `platform.claude.com`, the sign-in in step 3 usually isn't finished. The sandbox doesn't allow that host. Complete the sign-in outside the sandbox, then run step 4 again.
- **Blocked hosts:** messages about hosts such as `downloads.claude.ai` are expected. Add `--allow-host` only for a host you need.

## How enforcement works

```mermaid
flowchart LR
  CLI["agent-cage run / wrap"] --> OS{"OS sandbox"}
  OS -->|"macOS Seatbelt"| MAC["Writes: workspace + --allow-write; $HOME/.env/.ssh denied; --no-net locks egress to 127.0.0.1:port"]
  OS -->|"Linux bubblewrap"| LIN["Isolated tmpfs $HOME; .env masked; --no-net + --proxy-secret fails closed"]

  MAC --> CHILD["Sandboxed CLI or MCP server\n(--proxy-secret: cage_tok_... placeholder; --secret: real value)"]
  LIN --> CHILD

  CHILD -->|"HTTPS_PROXY / CONNECT"| CP{"credproxy\nProxy-Auth -> Allowlist -> Port 443"}
  CP -->|"Bad auth / unlisted / non-443"| BLK["407 / 403 Blocked"]
  CP -->|"--allow-host (no secret)"| TUN["SafeDialContext -> Blind TCP tunnel\n(zero MITM)"]
  CP -->|"--proxy-secret host"| SUB["Ephemeral RAM CA -> Host pin (400)\nSafeDialContext -> Header-only swap\nNo 3xx redirect -> Scrub response"]

  CHILD -->|"MCP STDIO (wrap)"| MCP{"MCP firewall\nSHA-256 pin + poisoning + policy"}
  MCP -->|"Rug-pull / poison / denied tool"| RPCERR["JSON-RPC -32001 / -32002\nBlocked with diff"]
  MCP -->|"Verified & allowed"| RED["Redact stdout/stderr -> Local JSONL log"]
```

See [docs/V02_ARCHITECTURE.md](docs/V02_ARCHITECTURE.md) for the full sandbox, credential-proxy and MCP firewall flowcharts.

## What a blocked leak looks like

```text
$ agent-cage audit
agent-cage audit (5 config file(s) scanned)
[HIGH] ~/.codex/config.toml [server: node_repl]
  Issue: local STDIO MCP server (node_repl) runs unsandboxed with full host user permissions and unpinned tool schemas

$ agent-cage run --workspace . --no-net --proxy-secret GITHUB_TOKEN=github-pat@api.github.com -- <agent>
# Inside the sandboxed agent:
#   $GITHUB_TOKEN               -> cage_tok_9a3f... (opaque placeholder, never the real key)
#   cat .env / ls ~/.ssh        -> PermissionError (blocked by OS sandbox)
#   connect 1.1.1.1:443         -> OSError (direct egress blocked by Seatbelt --no-net)
#   curl https://evil.test      -> [agent-cage] credproxy BLOCKED CONNECT to unlisted host evil.test (403)
#   curl -H "Authorization: Bearer $GITHUB_TOKEN" https://api.github.com/user
#                               -> placeholder swapped for the real token in the header; echoed secrets scrubbed
```

Example MCP config entry. Replace `your-mcp-server` with the command of a server that's already installed outside your home folder: on macOS the sandbox blocks the folder `npx` downloads to. On Linux, install it in a system folder such as `/usr/local/bin`, because the sandbox can't see `/opt` or your home folder.

`--allow-dir .` gives the server the folder it starts in. Use a project folder: `wrap` refuses to start if the folder is your home folder or contains it. If your MCP client starts servers in the home folder, replace `.` with the full path of a project folder.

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
        "your-mcp-server"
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

## Sandbox guarantees and honest limits (v0.4)

- **macOS:** Uses `/usr/bin/sandbox-exec` (Seatbelt) with default-deny `$HOME` reads (allowing only `--workspace` / `--allow-dir` / `--allow-write`), Mach IPC blocks (`SecurityServer`, `launchservicesd`, `appleevents`), explicit denies for sensitive paths, `.env*` and `.dev.vars`, write restrictions to declared directories plus isolated per-run `TMPDIR`, and `--no-net` outbound + DNS blocking. When combined with `--proxy-secret`, `--no-net` permits loopback TCP solely to `agent-cage`'s local credential proxy port. `run` and `wrap` restart `agent-cage` without the host environment before they start the wrapped program, because macOS lets a program read the environment another program was started with and the sandbox can't block that. For the same reason, the wrapped program can still read the command-line arguments of your other programs, and the start-up environment of those that macOS doesn't mark as restricted. Apple's own programs are restricted; programs you build or install yourself usually aren't. Don't start other programs with a secret in their environment or arguments while an untrusted program runs in the sandbox.
- **Linux:** Uses `bubblewrap` (`bwrap`) with isolated `$HOME` (`tmpfs`), `--unshare-pid --unshare-ipc --unshare-uts --cap-drop ALL`, explicit bind mounts, re-masked sensitive paths, `.env*` and `.dev.vars` files, and `--unshare-net` when `--no-net` is set. These environment files are found when the sandbox starts, up to four folders deep and 256 files; `node_modules`, `vendor` and `.git` are skipped. Because `--unshare-net` isolates loopback on Linux, `--no-net` cannot currently be combined with `--proxy-secret` on Linux (fails closed). `--workspace`, `--allow-dir` and `--allow-write` refuse a folder that shows your whole home folder through a bind mount or another mount of the same filesystem. They don't recognise a mount of only part of it, such as `~/.ssh`, or a home folder shown again through a different filesystem, such as `bindfs` or a network share.
- **Ubuntu 24.04:** Its default AppArmor setting can stop `bwrap` from creating the sandbox. `agent-cage` then exits without running your program, and you see `bwrap: setting up uid map: Permission denied` or `bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted`. To allow it until the next restart, run `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`. This turns off a protection for the whole computer: programs can then use extra privileges inside user namespaces, which exposes more of the kernel to attack. Decide whether you accept that first. Tested on Ubuntu 24.04 (arm64) with `bubblewrap` 0.9.0.
- **Architecture & threat model:** See [docs/V02_ARCHITECTURE.md](docs/V02_ARCHITECTURE.md).

## Development

```bash
go test -v -race ./...
go vet ./...
```

## Licence and help with a rollout

- **Licence:** the CLI is open source under the [MIT License](LICENSE).
- **Rollout for a team:** for help setting `agent-cage` up across a team's machines, alone or together with repository controls on GitHub, see [raimisboss.com/agent-cage](https://raimisboss.com/agent-cage/).
