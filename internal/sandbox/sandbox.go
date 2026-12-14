package sandbox

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

// Mode controls which OS sandbox mechanism is used.
type Mode string

const (
	ModeAuto     Mode = "auto"
	ModeSeatbelt Mode = "seatbelt"
	ModeBwrap    Mode = "bwrap"
	ModeOff      Mode = "off"
)

// Config specifies process isolation and environment boundaries for a wrapped server.
type Config struct {
	Mode            Mode
	AllowDirs       []string
	AllowWriteDirs  []string
	DenyReadDirs    []string
	NoNet           bool
	AllowEnvFiles   bool
	PassEnv         []string
	InjectedSecrets map[string]string
	WorkDir         string
	HomeDir         string
}

// DefaultSensitiveHomePaths are credential and coding-agent config locations under $HOME
// blocked from wrapped MCP servers by default.
var DefaultSensitiveHomePaths = []string{
	".ssh",
	".aws",
	".gnupg",
	".kube",
	".docker",
	".netrc",
	".npmrc",
	".pypirc",
	".git-credentials",
	".azure",
	".config/gh",
	".config/gcloud",
	".config/op",
	".claude.json",
	".claude",
	".cursor",
	".codex",
	".gemini",
	"Library/Keychains",
}

// SafeDefaultEnvKeys are minimal non-secret host environment variables kept after scrubbing.
var SafeDefaultEnvKeys = map[string]bool{
	"PATH":                true,
	"HOME":                true,
	"USER":                true,
	"LOGNAME":             true,
	"TMPDIR":              true,
	"LANG":                true,
	"LC_ALL":              true,
	"LC_CTYPE":            true,
	"TERM":                true,
	"SHELL":               true,
	"XDG_RUNTIME_DIR":     true,
	"NODE_EXTRA_CA_CERTS": true,
	"SSL_CERT_FILE":       true,
	"SSL_CERT_DIR":        true,
}

// DetectCapability reports what native sandbox is available on the current host.
func DetectCapability() (Mode, string) {
	switch runtime.GOOS {
	case "darwin":
		if _, err := os.Stat("/usr/bin/sandbox-exec"); err == nil {
			return ModeSeatbelt, "macOS Seatbelt (/usr/bin/sandbox-exec)"
		}
		return ModeOff, "sandbox-exec not found on macOS"
	case "linux":
		if p, err := exec.LookPath("bwrap"); err == nil {
			return ModeBwrap, "Linux bubblewrap (" + p + ")"
		}
		return ModeOff, "bubblewrap (bwrap) not found in PATH"
	default:
		return ModeOff, fmt.Sprintf("native sandbox unsupported on %s", runtime.GOOS)
	}
}

// ResolveMode turns ModeAuto into a concrete platform Mode.
func ResolveMode(requested Mode) (Mode, error) {
	if requested == "" || requested == ModeAuto {
		detected, desc := DetectCapability()
		if detected == ModeOff {
			return ModeOff, fmt.Errorf("no native sandbox available (%s); pass --sandbox=off only if you accept running unsandboxed", desc)
		}
		return detected, nil
	}
	switch requested {
	case ModeSeatbelt:
		if runtime.GOOS != "darwin" {
			return "", fmt.Errorf("seatbelt sandbox is only supported on macOS (current OS: %s)", runtime.GOOS)
		}
		if _, err := os.Stat("/usr/bin/sandbox-exec"); err != nil {
			return "", fmt.Errorf("/usr/bin/sandbox-exec not available: %w", err)
		}
		return ModeSeatbelt, nil
	case ModeBwrap:
		if runtime.GOOS != "linux" {
			return "", fmt.Errorf("bubblewrap sandbox is only supported on Linux (current OS: %s)", runtime.GOOS)
		}
		if _, err := exec.LookPath("bwrap"); err != nil {
			return "", fmt.Errorf("bubblewrap (bwrap) not found in PATH: %w", err)
		}
		return ModeBwrap, nil
	case ModeOff:
		return ModeOff, nil
	default:
		return "", fmt.Errorf("unknown sandbox mode %q (valid: auto, seatbelt, bwrap, off)", requested)
	}
}

// ScrubEnv strips host environment variables except SafeDefaultEnvKeys and explicit passEnv,
// then injects the resolved secrets.
func ScrubEnv(hostEnv []string, passEnv []string, injected map[string]string) []string {
	passSet := make(map[string]bool, len(passEnv))
	for _, k := range passEnv {
		k = strings.TrimSpace(k)
		if k != "" {
			passSet[k] = true
		}
	}

	resultMap := map[string]string{}
	for _, entry := range hostEnv {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if SafeDefaultEnvKeys[k] || passSet[k] {
			resultMap[k] = v
		}
	}
	for k, v := range injected {
		resultMap[k] = v
	}

	keys := make([]string, 0, len(resultMap))
	for k := range resultMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+resultMap[k])
	}
	return out
}

// BuildSeatbeltProfile generates an Apple Seatbelt (.sb) sandbox policy.
// Seatbelt applies the last matching rule, so explicit credential denies are placed last.
func BuildSeatbeltProfile(cfg Config) string {
	home := cfg.HomeDir
	if home == "" {
		home, _ = os.UserHomeDir()
	}

	var b strings.Builder
	b.WriteString("(version 1)\n")
	b.WriteString("(allow default)\n\n")

	// Restrict all writes to temp paths, null/tty devices, and explicitly allowed write dirs.
	b.WriteString("; Default-deny filesystem writes outside explicit allowlist\n")
	b.WriteString("(deny file-write*)\n")
	b.WriteString("(allow file-write*\n")
	b.WriteString("  (literal \"/dev/null\")\n")
	b.WriteString("  (literal \"/dev/tty\")\n")
	b.WriteString("  (literal \"/dev/dtracehelper\")\n")
	b.WriteString("  (subpath \"/tmp\")\n")
	b.WriteString("  (subpath \"/private/tmp\")\n")
	b.WriteString("  (subpath \"/private/var/folders\")\n")
	if tmpDir := os.TempDir(); tmpDir != "" {
		for _, p := range expandPathVariants(tmpDir) {
			fmt.Fprintf(&b, "  (subpath %q)\n", p)
		}
	}
	for _, dir := range cfg.AllowWriteDirs {
		for _, p := range expandPathVariants(dir) {
			fmt.Fprintf(&b, "  (subpath %q)\n", p)
		}
	}
	b.WriteString(")\n\n")

	// Block network egress/ingress if requested (allow local Unix domain sockets for OS IPC).
	if cfg.NoNet {
		b.WriteString("; Block remote network access\n")
		b.WriteString("(deny network-outbound (remote ip))\n")
		b.WriteString("(deny network-inbound)\n\n")
	}

	// Block sensitive credential directories and files (placed last so denies always win).
	b.WriteString("; Block reads to sensitive host credential stores and AI agent configs\n")
	denyPaths := collectDenyPaths(home, cfg.DenyReadDirs)
	if len(denyPaths) > 0 {
		b.WriteString("(deny file-read*\n")
		for _, p := range denyPaths {
			fmt.Fprintf(&b, "  (subpath %q)\n", p)
		}
		b.WriteString(")\n")
		b.WriteString("(deny file-write*\n")
		for _, p := range denyPaths {
			fmt.Fprintf(&b, "  (subpath %q)\n", p)
		}
		b.WriteString(")\n")
	}

	if !cfg.AllowEnvFiles {
		b.WriteString("\n; Block reading .env files unless --allow-env-files is passed\n")
		b.WriteString("(deny file-read* (regex #\"(^|/)\\.env(\\.[^/]+)?$\"))\n")
	}

	return b.String()
}

// BuildBwrapArgs builds Linux bubblewrap arguments with an isolated empty $HOME
// and read-only system mounts.
func BuildBwrapArgs(cfg Config, command string, args []string) []string {
	home := cfg.HomeDir
	if home == "" {
		home, _ = os.UserHomeDir()
	}

	bwrapArgs := []string{
		"--die-with-parent",
		"--new-session",
		"--unshare-pid",
		"--proc", "/proc",
		"--dev", "/dev",
		"--tmpfs", "/tmp",
	}
	if cfg.NoNet {
		bwrapArgs = append(bwrapArgs, "--unshare-net")
	}

	roSystemPaths := []string{
		"/usr", "/bin", "/sbin", "/lib", "/lib64",
		"/etc/ssl", "/etc/ca-certificates", "/etc/resolv.conf", "/etc/hosts", "/etc/passwd", "/etc/group",
	}
	for _, p := range roSystemPaths {
		if _, err := os.Stat(p); err == nil {
			bwrapArgs = append(bwrapArgs, "--ro-bind", p, p)
		}
	}

	// Mount an empty tmpfs over $HOME so ~/.ssh, ~/.aws, etc. do not exist inside the sandbox.
	if home != "" {
		bwrapArgs = append(bwrapArgs, "--tmpfs", home)
	}

	for _, dir := range cfg.AllowDirs {
		abs, err := filepath.Abs(dir)
		if err != nil {
			continue
		}
		bwrapArgs = append(bwrapArgs, "--ro-bind", abs, abs)
	}
	for _, dir := range cfg.AllowWriteDirs {
		abs, err := filepath.Abs(dir)
		if err != nil {
			continue
		}
		bwrapArgs = append(bwrapArgs, "--bind", abs, abs)
	}

	if cfg.WorkDir != "" {
		if abs, err := filepath.Abs(cfg.WorkDir); err == nil {
			bwrapArgs = append(bwrapArgs, "--chdir", abs)
		}
	}

	bwrapArgs = append(bwrapArgs, "--", command)
	bwrapArgs = append(bwrapArgs, args...)
	return bwrapArgs
}

// PrepareCommand constructs an exec.Cmd for the child MCP server wrapped in the resolved
// OS sandbox, along with a cleanup callback to remove any temporary Seatbelt profile file.
func PrepareCommand(cfg Config, command string, args []string) (*exec.Cmd, Mode, func(), error) {
	resolved, err := ResolveMode(cfg.Mode)
	if err != nil {
		return nil, "", nil, err
	}

	cleanup := func() {}
	var cmd *exec.Cmd

	switch resolved {
	case ModeSeatbelt:
		profile := BuildSeatbeltProfile(cfg)
		tmpFile, err := os.CreateTemp("", "agent-cage-*.sb")
		if err != nil {
			return nil, "", nil, fmt.Errorf("create seatbelt profile: %w", err)
		}
		profilePath := tmpFile.Name()
		if _, err := tmpFile.WriteString(profile); err != nil {
			tmpFile.Close()
			os.Remove(profilePath)
			return nil, "", nil, fmt.Errorf("write seatbelt profile: %w", err)
		}
		if err := tmpFile.Close(); err != nil {
			os.Remove(profilePath)
			return nil, "", nil, err
		}
		cleanup = func() { _ = os.Remove(profilePath) }

		sbArgs := make([]string, 0, len(args)+3)
		sbArgs = append(sbArgs, "-f", profilePath, command)
		sbArgs = append(sbArgs, args...)
		cmd = exec.Command("/usr/bin/sandbox-exec", sbArgs...)

	case ModeBwrap:
		bwrapArgs := BuildBwrapArgs(cfg, command, args)
		cmd = exec.Command("bwrap", bwrapArgs...)

	case ModeOff:
		cmd = exec.Command(command, args...)
	}

	if cfg.WorkDir != "" {
		cmd.Dir = cfg.WorkDir
	}
	cmd.Env = ScrubEnv(os.Environ(), cfg.PassEnv, cfg.InjectedSecrets)

	return cmd, resolved, cleanup, nil
}

func collectDenyPaths(home string, extra []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		for _, v := range expandPathVariants(p) {
			if v != "" && !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
	}
	if home != "" {
		for _, rel := range DefaultSensitiveHomePaths {
			add(filepath.Join(home, rel))
		}
	}
	for _, p := range extra {
		add(p)
	}
	sort.Strings(out)
	return out
}

func expandPathVariants(p string) []string {
	if p == "" {
		return nil
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = filepath.Clean(p)
	}
	variants := []string{abs}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil && resolved != abs {
		variants = append(variants, resolved)
	}
	return variants
}
