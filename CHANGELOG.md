# Changelog

All notable user-visible changes to this project are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Mermaid flowcharts of the enforcement paths in `docs/`, checked against the code.
- CI smoke test with a synthetic fixture on Linux and macOS.

### Changed
- The `agent-cage --help` example uses `your-mcp-server` instead of an archived npm package that could not start inside the macOS sandbox.

### Security
- The sandbox now blocks every file whose name starts with `.env`, including `.envrc` and `.env-production`, which were readable before. `--allow-env-files` still turns this off. Templates such as `.env.example` stay blocked. `agent-cage audit` reports the same names, except templates.
- On macOS, `.env*` and `.dev.vars` files are now blocked whatever their letter case, as on Linux.
- Errors from failed credential proxy requests no longer include the URL path or query string, and known secrets are redacted, both in the local audit log and in the response to the wrapped process.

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

[Unreleased]: https://github.com/raimisboss/agent-cage/compare/v0.2.2...HEAD
[0.2.2]: https://github.com/raimisboss/agent-cage/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/raimisboss/agent-cage/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/raimisboss/agent-cage/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/raimisboss/agent-cage/releases/tag/v0.1.0
