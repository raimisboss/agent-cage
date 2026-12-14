# agent-cage v0.2 Architecture & Threat Model

Local-first, zero-surveillance secret-blind workspace wrapper (`agent-cage run`) and domain-bound outbound credential proxy (`internal/credproxy`). Zero external Go dependencies, zero permanent system trust-store modifications, zero telemetry.

## 1. Secret-Blind Agent Workspace Wrapper (`agent-cage run`)

`agent-cage run` executes an entire AI coding CLI (`claude`, `codex`, `gemini`, build/test scripts) inside the native OS sandbox (`sandbox-exec` on macOS, `bubblewrap` on Linux):

- **Default filesystem boundary:** `--workspace` (defaults to `.`) is mounted read/write. Reads under `$HOME` outside `--workspace`, `--allow-dir`, and `--allow-write` are kernel-blocked (metadata traversal only). Sensitive paths (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.docker`, browser cookies, `Library/Keychains`, AI client configs, shell histories) and `.env*` / `.dev.vars` files are always denied unless explicitly overridden (`--allow-env-files`).
- **Interactive TTY passthrough:** By default, `stdin`, `stdout`, and `stderr` attach directly to the host terminal so interactive TUI coding agents keep colors, raw input, and resize signals intact. Because real secrets stay outside the child process (via `--proxy-secret`), the agent never holds raw tokens to leak. For headless or CI runs, `--redact-output` pipes stdout/stderr through `secrets.Redactor`.
- **Environment hygiene:** Host environment variables are stripped to `SafeDefaultEnvKeys` plus explicit `--pass-env`, placeholder tokens for `--proxy-secret`, and optional `--secret` injections.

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

## 3. Threat Model & Mitigations

| Attack Vector | Mitigation |
| --- | --- |
| Prompt injection dumps `env` / `process.env` | Child holds only `cage_tok_<32hex>`, never the real secret. |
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
