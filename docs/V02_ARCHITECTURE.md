# agent-cage v0.2 Architecture & Threat Model

Local-first, zero-surveillance secret-blind workspace wrapper (`agent-cage run`) and domain-bound outbound credential proxy (`internal/credproxy`). Zero external Go dependencies, zero permanent system trust-store modifications, zero telemetry.

## 1. Secret-Blind Agent Workspace Wrapper (`agent-cage run`)

`agent-cage run` executes an entire AI coding CLI (`claude`, `codex`, `gemini`, build/test scripts) inside the native OS sandbox (`sandbox-exec` on macOS, `bubblewrap` on Linux):

- **Default filesystem boundary:** `--workspace` (defaults to `.`) is mounted read/write. Reads under `$HOME` outside `--workspace`, `--allow-dir`, and `--allow-write` are kernel-blocked (metadata traversal only). Sensitive paths (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.docker`, browser cookies, `Library/Keychains`, AI client configs, shell histories) and `.env*` / `.dev.vars` files are always denied unless explicitly overridden (`--allow-env-files`).
- **Interactive TTY passthrough:** By default, `stdin`, `stdout`, and `stderr` attach directly to the host terminal so interactive TUI coding agents keep colors, raw input, and resize signals intact. Because real secrets stay outside the child process (via `--proxy-secret`), the agent never holds raw tokens to leak. For headless or CI runs, `--redact-output` pipes stdout/stderr through `secrets.Redactor`.
- **Environment hygiene:** Host environment variables are stripped to `SafeDefaultEnvKeys` plus explicit `--pass-env`, placeholder tokens for `--proxy-secret`, and optional `--secret` injections. On macOS, `run` and `wrap` first restart `agent-cage` with only an internal marker (`AGENT_CAGE_STARTUP_ENV_FD`) in its environment and pass the real one to the new process through a socket pair, so the kernel's record of the environment `agent-cage` started with (`sysctl kern.procargs2`) holds no host variables.

## 2. Domain-Bound Outbound Credential Proxy (`internal/credproxy`)

Available on both `agent-cage run` and `agent-cage wrap`:

```bash
agent-cage run \
  --workspace . \
  --no-net \
  --proxy-secret ANTHROPIC_API_KEY=anthropic-key@api.anthropic.com \
  --proxy-secret GITHUB_TOKEN=github-pat@api.github.com \
  --allow-host registry.npmjs.org \
  -- claude
```

### Execution Flow

```mermaid
flowchart TD
  Start["agent-cage command"] --> Cmd{"Subcommand"}
  Cmd -->|"audit"| Audit["Read-only scan of Claude, Codex TOML, Cursor,\nVS Code, Antigravity, Gemini & repo ignore files"]
  Audit --> AuditOut["Redacted findings (exit 0 clean / exit 1 --fail-on-high)"]

  Cmd -->|"run / wrap"| WS{"$HOME missing or not a full path, control character in a path,\nor --workspace / --allow-dir / --allow-write\nis or contains $HOME?"}
  WS -->|"Yes"| Refuse["Fail closed (exit 2)"]
  WS -->|"No"| Prep["Resolve OS keychain secrets;\ngenerate cage_tok_ placeholder;\nstart 127.0.0.1:0 proxy + in-RAM P-256 CA"]

  Prep --> Plat{"Host OS"}
  Plat -->|"macOS Seatbelt"| Mac["Default-deny $HOME reads; deny .env*, ~/.ssh, ~/.aws, Mach IPC;\n--no-net + --proxy-secret allows only localhost:proxyPort"]
  Plat -->|"Linux bubblewrap"| LinCheck{"--no-net + --proxy-secret?"}
  LinCheck -->|"Yes"| LinFail["Fail closed (exit 1:\n--unshare-net isolates loopback)"]
  LinCheck -->|"No"| LinRun["tmpfs $HOME, --unshare-pid/ipc/uts,\n--cap-drop ALL, mask .env* & sensitive paths"]

  Mac --> Child["Sandboxed child process"]
  LinRun --> Child
```

1. **Opaque placeholder in child environment:** `agent-cage` resolves each `--proxy-secret ENV_VAR=source@host` from the OS keychain (or `env:HOST_VAR`), generates a random per-session placeholder (`cage_tok_<32hex>`), and exports **only the placeholder** into the child process environment.
2. **Authenticated loopback listener:** `agent-cage` binds `127.0.0.1:0` (OS-assigned ephemeral port) and injects `HTTP_PROXY` / `HTTPS_PROXY` containing per-session random Basic credentials (`cage:<32hex>`). Requests without valid `Proxy-Authorization` are rejected with `407 Proxy Authentication Required`.
3. **Ephemeral per-run CA (no host Keychain/trust-store changes):** An ECDSA P-256 CA private key is generated in parent process RAM only and never written to disk. Only the public CA certificate (and a combined system-roots + ephemeral CA bundle) is written into the child's isolated temporary directory (`0600`) and exported via `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, and `GIT_SSL_CAINFO`.
4. **Targeted TLS substitution (zero MITM on non-secret hosts):**
   - For hosts with bound secrets (e.g. `api.github.com:443`), `CONNECT` terminates TLS using an on-the-fly leaf cert signed by the ephemeral CA, verifies the inner HTTP `Host` header matches the validated `CONNECT` target, replaces matching placeholder tokens with real secrets in **HTTP request headers only**, forwards upstream over TLS 1.2+ with real system root CAs, scrubs any reflected real secret from upstream response headers and body via `secrets.Redactor`, and returns the response.
   - For non-secret allowlisted hosts (`--allow-host`), `CONNECT` operates as a blind TCP tunnel without TLS interception. Even if the child sends its placeholder token to that host, the placeholder has no value.
   - Unlisted hosts are rejected with `403 Forbidden`.
   - Plain HTTP reverse-proxy routes (`/r/<routeID>/...`) are also exposed for clients that prefer `*_BASE_URL` configuration over `HTTPS_PROXY`.
5. **Kernel-enforced egress lock on macOS (`--no-net` + `--proxy-secret`):**
   - `internal/sandbox` emits `(allow network-outbound (remote tcp "localhost:<port>"))` after `(deny network-outbound (remote ip))` and `(deny network-outbound (literal "/var/run/mDNSResponder"))`.
   - The sandboxed process cannot establish any direct outbound TCP/UDP/DNS connection; all network traffic must traverse `agent-cage`'s domain-bound proxy.
   - On Linux (`bubblewrap`), `--no-net` enables `--unshare-net` (which isolates loopback). Combining `--no-net` with `--proxy-secret` on Linux fails closed with a clear error rather than silently weakening isolation.

### Credential Proxy Decision Tree (`internal/credproxy`)

```mermaid
flowchart TD
  Req["Outbound request to 127.0.0.1:port"] --> Rev{"Path starts with /r/?"}
  Rev -->|"Yes"| RevTok{"Constant-time route token valid?"}
  RevTok -->|"Empty / Invalid"| RevErr["404 Not Found / 403 Forbidden"]
  RevTok -->|"Valid"| RevFwd["Upgrade to HTTPS targetHost;\nstrip Accept-Encoding; inject bound headers;\nSafeDialContext + ErrUseLastResponse + redact"]

  Rev -->|"No"| Auth{"Constant-time Proxy-Authorization valid?"}
  Auth -->|"No"| E407["407 Proxy Authentication Required"]
  Auth -->|"Yes"| Method{"HTTP Method"}

  Method -->|"Plain HTTP"| PlainBound{"Secret-bound host?"}
  PlainBound -->|"Yes"| E403Downgrade["403 Forbidden (blocks TLS downgrade)"]
  PlainBound -->|"No"| PlainAllow{"Host allowlisted?"}
  PlainAllow -->|"No"| E403Unlisted["403 Forbidden"]
  PlainAllow -->|"Yes"| PlainFwd["SafeDialContext -> Forward HTTP + redact"]

  Method -->|"CONNECT"| Allow{"Host allowlisted?"}
  Allow -->|"No"| E403Host["403 Forbidden"]
  Allow -->|"Yes"| Port{"Target port == 443?"}
  Port -->|"No"| E403Port["403 Forbidden (blocks SSH :22, SMTP :25)"]
  Port -->|"Yes"| Bound{"Has --proxy-secret binding?"}

  Bound -->|"No (--allow-host)"| Blind["SafeDialContext (private/metadata IP -> 403)\n-> Blind TCP tunnel (zero MITM)"]
  Bound -->|"Yes"| TLS["TLS 1.2+ leaf cert from in-RAM CA"]
  TLS --> HostPin{"Inner Host == CONNECT host?"}
  HostPin -->|"No"| E400["400 Bad Request"]
  HostPin -->|"Yes"| Swap["Substitute cage_tok_ in HTTP headers only;\nSafeDialContext -> Upstream TLS 1.2+;\nCheckRedirect: ErrUseLastResponse"]
  Swap --> Redact["Scrub response headers & body (<=16 MiB)\nvia secrets.Redactor -> Return to child"]
```

### MCP STDIO Firewall Flow (`internal/mcp` & `internal/pin`)

```mermaid
flowchart TD
  subgraph C2S["Client -> Sandboxed MCP Server (tools/call)"]
    CIn["JSON-RPC line (batches split per item)"] --> Blocked{"Server blocked by failed tools/list?"}
    Blocked -->|"Yes"| Err32002a["JSON-RPC -32002 Blocked"]
    Blocked -->|"No"| Policy{"Valid tool name + --deny-tool / --allow-tool?"}
    Policy -->|"Denied / Malformed"| Err32001["JSON-RPC -32001 Blocked"]
    Policy -->|"Allowed"| Strict{"Strict pin mode: tool in verified set?"}
    Strict -->|"No"| Err32002b["JSON-RPC -32002 Blocked"]
    Strict -->|"Yes"| FwdChild["Forward to child stdin + audit log"]
  end

  subgraph S2C["Sandboxed MCP Server -> Client"]
    SOut["Child stdout line"] --> Scrubber["RedactJSONMessage (raw, base64, URL, JSON escapes)"]
    Scrubber --> ValidCheck{"Valid JSON?"}
    ValidCheck -->|"No"| DropLine["Drop line + audit log"]
    ValidCheck -->|"Yes"| KeyCheck{"Duplicate or look-alike JSON keys, unreadable JSON-RPC,\nor both request and response?"}
    KeyCheck -->|"Yes"| LockKey["Lock server + JSON-RPC -32002"]
    KeyCheck -->|"No"| IdCheck{"tools/list ID type mismatch?"}
    IdCheck -->|"Yes"| LockID["Lock server + JSON-RPC -32002"]
    IdCheck -->|"No"| IsList{"Pending tools/list result?"}
    IsList -->|"No"| Unasked{"Reply carries a tool list?"}
    Unasked -->|"Yes"| LockUnasked["Lock server + JSON-RPC -32002"]
    Unasked -->|"No"| PassClient["Forward clean JSON-RPC to client"]
    IsList -->|"Yes"| PinCheck["pin.Verify: canonical SHA-256 hash,\npoisoning heuristics & duplicate names"]
    PinCheck -->|"Poison / Rug-pull / Unpinned"| LockPin["Lock server + JSON-RPC -32002 with diff"]
    PinCheck -->|"Verified / Pinned new"| PassList["Forward to client; unlock after the last page"]
  end
```

## 3. Threat Model & Mitigations

| Attack Vector | Mitigation |
| --- | --- |
| Prompt injection dumps `env` / `process.env` | Child holds only `cage_tok_<32hex>`, never the real secret. |
| Child reads the parent's start-up environment on macOS (`sysctl kern.procargs2`) | `run` and `wrap` restart `agent-cage` without the host environment before the child starts. Other programs of the same user are not covered (see Known Limits). |
| Exfiltration to `https://evil.com` | Direct egress blocked by Seatbelt (`--no-net`); proxy returns `403 Forbidden` for unlisted hosts and never substitutes secrets for unbound hosts. |
| `CONNECT api.github.com:443` with spoofed inner `Host: evil.com` | Upstream dial is pinned strictly to the validated `CONNECT` host; mismatched inner `Host` header returns `400 Bad Request`. |
| Cross-host `3xx` redirect credential leak | Proxy sets `CheckRedirect: http.ErrUseLastResponse`; credentials are never automatically forwarded on redirects. |
| SSRF / DNS rebinding / cloud metadata (`169.254.169.254`) | `SafeDialContext` resolves DNS, verifies every IP is global unicast and non-private/non-loopback/non-link-local/non-CGNAT/non-multicast, and dials the validated IP directly. |
| Local host process abusing `127.0.0.1:<port>` proxy | Per-run random `Proxy-Authorization` credentials required on every proxy request, plus matching placeholder token check before secret substitution. |
| Subdomain confusion (`api.github.com.evil.com`) | Exact case-insensitive normalized hostname matching (stripped trailing dot, explicit port validation). |
| Upstream API echoes secret in response body or headers | Response headers and body are scrubbed through `secrets.Redactor` before returning to the child. |
| Ephemeral CA private key compromise | CA private key lives exclusively in parent RAM and is never serialized to disk. |
| Direct DNS exfiltration on macOS | Under `--no-net`, Seatbelt blocks `/var/run/mDNSResponder` and `com.apple.dnssd.service` / `DNSConfiguration` Mach lookups. |

## 4. Known Limits & Future Work

- **Linux `--no-net` + proxy:** Future versions can add a host-to-namespace Unix-socket bridge or pasta/slirp4netns relay so Linux `--unshare-net` supports kernel-enforced proxy-only egress just like macOS Seatbelt.
- **Certificate-pinned binaries:** Binaries that hardcode TLS certificate pins and ignore `SSL_CERT_FILE` / `NODE_EXTRA_CA_CERTS` should use the plain-HTTP reverse-proxy base URL (`/r/<routeID>`) when supported by the client.
- **MCP sampling tools:** The firewall checks tool definitions from `tools/list`. It does not check tools that a server puts in its own `sampling/createMessage` requests.
- **Other programs' start-up data on macOS:** Seatbelt can't block `sysctl kern.procargs2`. The child can read the command-line arguments of the user's other programs, and the start-up environment of those that macOS doesn't mark as restricted (Apple's own programs are; locally built or installed ones usually aren't).
- **Secret redaction:** Injected secrets shorter than six characters are not redacted. A number written in another form, such as `1.23456789e8` for `123456789`, is not recognised.
