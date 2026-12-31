# Changelog

All notable user-visible changes to this project are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed
- The local log now tells a failed connection from a refused one. If an allowed host can't be reached, for example because the network is down, the credential proxy records `error`. It records `blocked` only when `agent-cage` refuses the request. Before, most failed connections were recorded as `blocked`, and an address refused on a `*_BASE_URL` route was recorded as `error`. If you have a script that reads the log, check which of the two it looks for.
- The README explains the Ubuntu 24.04 setting that can stop the sandbox from starting, and how to change it.

### Fixed
- Unencrypted HTTP requests to an allowed host that fail or are refused because of the address are now recorded in the local log. Before, they were missing from it.

## [0.4.2] - 2026-12-31

### Security
- On macOS, `agent-cage run` and `agent-cage wrap` now restart themselves without the host environment before they start the wrapped program, and keep their own copy in memory. Only one internal marker, `AGENT_CAGE_STARTUP_ENV_FD`, is left in the environment they restart with. Settings that Go reads at launch, such as `GOMAXPROCS`, therefore no longer affect agent-cage itself. Before, the wrapped program could ask macOS for the environment agent-cage was started with (`sysctl kern.procargs2`). It could read every host variable that agent-cage had removed, including the real value behind `--secret NAME=env:VAR` or `--proxy-secret NAME=env:VAR@host`. Secrets from the keychain were not exposed this way. Linux is not affected.
- The macOS sandbox can't block that request, so one limit remains. A wrapped program can still read the command-line arguments of your other programs, and the start-up environment of those that macOS doesn't mark as restricted. Apple's own programs are restricted; programs you build or install yourself usually aren't. While an untrusted program runs in the sandbox, don't start other programs with a secret in their environment or arguments.
- `agent-cage run` now refuses `--allow-dir` or `--allow-write` set to your home folder or a folder that contains it, as `agent-cage wrap` already did. Before, `run --allow-dir "$HOME"` made most of the home folder readable and `run --allow-write "$HOME"` made it writable. Paths that are always blocked, such as `~/.ssh`, stayed blocked. On Linux, these two flags now also get the mount check that `run --workspace` has.
- `agent-cage audit` no longer prints the full address of a remote MCP server that uses unencrypted HTTP. It prints the scheme and host only. Before, a user name, password, path or query string in the address appeared in the report and in the `--json` output, and any of them can hold a credential.
- `agent-cage audit` no longer prints an MCP server's arguments in the `agent-cage wrap` command it suggests. It prints `<original arguments>` instead, so copy the arguments from your own config. Before, only values that matched a known credential pattern were hidden, so an ordinary password such as `--password VALUE` appeared in the report and in the `--json` output. If the config's command field contains a space, an address or an assignment such as `TOKEN=value`, the report prints `<original command>` instead of the field. A plain program name or path is still shown.

## [0.4.1] - 2026-12-30

### Security
- `agent-cage wrap` now blocks server messages that could get an unchecked tool list past pinning and the prompt-injection check. Before, a malicious MCP server could word its reply so that the proxy checked a different tool list from the one the client used, or forwarded the reply without checking it. The proxy now blocks field names that differ only by a look-alike letter, messages it can't parse, messages that are both a request and a response, and tool lists in any reply except the answer to a `tools/list` request. It does not check tool definitions that a server puts in its own `sampling/createMessage` requests. A blocked server now stays blocked until its whole tool list passes, not just the first page, and a `tools/list` reply without a tools array is blocked instead of being pinned as an empty list. After a rejection, the proxy also drops the rejected request and any pages already received.
- A secret made only of digits is now redacted when a server sends it as a JSON number. Before, it passed through, and a changed tool schema could copy it into the change report on stderr, in the audit log and in the error sent to the client. The report now also redacts values from older pins. A pin that holds such a number no longer matches, so agent-cage blocks the tool list once: run `agent-cage pin reset <server>`, which also removes the number from the pin file.
- A response whose `id` holds a secret is now blocked, so a tool list can't skip verification that way. Injected secrets shorter than six characters, and numbers written in another form such as `1.23456789e8`, are still not redacted.
- An error response now has a null `id` when the message's `id` is an object or array, so it can't carry a secret back to the client.
- A line with extra text after its JSON value, or with white space that JSON doesn't allow, is now dropped as invalid. Before, redacting it could cut it down to valid JSON, which was then passed on.

### Changed
- `agent-cage wrap` now drops lines from the MCP server's standard output that aren't valid JSON, such as stray log text, and records that in the local log. Before, it passed them to the client. The MCP specification doesn't allow such lines.

## [0.4.0] - 2026-12-29

### Changed
- The macOS release files now need macOS 12 or later, because Go 1.26 no longer supports macOS 11. Version 0.3.1 is the last release built for macOS 11.

### Security
- Release files are now built with Go 1.26.12. Version 0.3.1 was built with Go 1.24.13, whose standard library has known vulnerabilities in code that agent-cage calls. If you build from a copy of this repository, Go's default settings download 1.26.12 when your version is older. With `GOTOOLCHAIN=local`, Go uses the version you have, so an older one can still build in the vulnerable library. With `GOTOOLCHAIN=path`, an older version fails to build unless 1.26.12 is on your `PATH`. `go install ...@latest` also uses the version you have, so update Go first.

## [0.3.1] - 2026-12-23

### Security
- On Linux, `agent-cage wrap --allow-dir` and `--allow-write` and `agent-cage run --workspace` now also refuse a folder that contains your home folder through another mount, such as a bind mount. Before, a folder above that second path was accepted and the home folder's files were readable there. They also refuse to start if the mount table can't be checked. A home folder shared again through a different filesystem, such as `bindfs` or a network share, still isn't recognised, nor is a mount of only part of it.

## [0.3.0] - 2026-12-23

### Added
- Mermaid flowcharts of the enforcement paths in `docs/`, checked against the code.
- CI smoke test with a synthetic fixture on Linux and macOS.

### Changed
- The `agent-cage --help` example uses `your-mcp-server` instead of an archived npm package that could not start inside the macOS sandbox.

### Security
- `agent-cage wrap` now refuses to start when `--allow-dir` or `--allow-write` is your home folder or a folder that contains it. Before, `--allow-dir .` in the home folder let the MCP server read most files there. If your MCP client starts servers in the home folder, use the full path of a project folder instead of `.`. For the same reason, `agent-cage run` now also refuses a `--workspace` that contains the home folder or links to it, and checks this before it reads any secret.
- `agent-cage run` and `agent-cage wrap` now refuse to start when `HOME` is missing or isn't a full path. Before, the macOS sandbox then left files in the home folder readable.
- `agent-cage run` and `agent-cage wrap` now refuse a folder path that contains a control character, such as a tab, or a link to one. Before, the macOS sandbox dropped the character and could allow a different folder, including the home folder.
- The sandbox now blocks every file whose name starts with `.env`, including `.envrc` and `.env-production`, which were readable before. `--allow-env-files` still turns this off. Templates such as `.env.example` stay blocked. `agent-cage audit` reports the same names, except templates. On Linux, the sandbox hides only the files it finds at start, up to four folders deep and 256 files, and skips `.git`, `node_modules` and `vendor`.
- When the credential proxy can't complete a request to an upstream host, the error in the local audit log and in the reply to the wrapped process no longer includes the path or query string of the requested URL, or of an invalid redirect URL. Known secrets of six characters or more are redacted from it.
- The credential proxy no longer passes on the upstream host's HTTP status text, which could repeat a secret. It sends the standard text for the status code instead.

## [0.2.2] - 2026-12-14

### Fixed
- macOS Seatbelt profile now denies only the `TIOCSTI` ioctl, so interactive terminal tools keep raw mode.

## [0.2.1] - 2026-12-14

### Added
- MIT licence and a demo transcript in the README.

### Security
- Fixed findings from a security audit: JSON key collisions, credential injection limited to auth headers, Seatbelt hardening, SSRF guard and shell quoting.

## [0.2.0] - 2026-12-14

### Added
- `agent-cage run` command.
- Domain-bound credential proxy: real tokens stay outside the child process and are injected only into HTTPS requests to allowlisted hosts.

## [0.1.0] - 2026-12-14

### Added
- MCP server sandbox (macOS Seatbelt, Linux bubblewrap), keychain secret broker with output redaction, MCP tool pinning ("rug-pull" firewall) and local config auditor.
- CI and cross-platform release workflows.

### Fixed
- Shutdown hang, ANSI stripping, pin collisions and multi-line keychain secrets.

[Unreleased]: https://github.com/raimisboss/agent-cage/compare/v0.4.2...HEAD
[0.4.2]: https://github.com/raimisboss/agent-cage/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/raimisboss/agent-cage/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/raimisboss/agent-cage/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/raimisboss/agent-cage/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/raimisboss/agent-cage/compare/v0.2.2...v0.3.0
[0.2.2]: https://github.com/raimisboss/agent-cage/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/raimisboss/agent-cage/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/raimisboss/agent-cage/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/raimisboss/agent-cage/releases/tag/v0.1.0
