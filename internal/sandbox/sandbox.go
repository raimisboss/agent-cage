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
	Mode               Mode
	AllowDirs          []string
	AllowWriteDirs     []string
	DenyReadDirs       []string
	NoNet              bool
	AllowEnvFiles      bool
	PassEnv            []string
	InjectedSecrets    map[string]string
	WorkDir            string
	HomeDir            string
	TempDir            string // optional per-run isolated temp directory
	AllowLocalTCPPorts []int  // optional localhost TCP ports allowed even when NoNet is true (e.g. credproxy)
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
	".config/agent-cage",
	".local/state/agent-cage",
	".claude.json",
	".claude",
	".cursor",
	".codex",
	".codeium",
	".gemini",
	".zsh_history",
	".bash_history",
	".python_history",
	"Library/Keychains",
	"Library/Cookies",
	"Library/Safari",
	"Library/Application Support/Claude",
	"Library/Application Support/Code",
	"Library/Application Support/Google/Chrome",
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

	// Block Mach IPC services that allow sandbox escapes (LaunchServices, AppleEvents)
	// or direct host keychain queries via securityd.
	b.WriteString("; Block Mach IPC services for host keychain and LaunchServices/AppleEvents escapes\n")
	b.WriteString("(deny mach-lookup\n")
	b.WriteString("  (global-name \"com.apple.SecurityServer\")\n")
	b.WriteString("  (global-name \"com.apple.securityd\")\n")
	b.WriteString("  (global-name \"com.apple.securityd.xpc\")\n")
	b.WriteString("  (global-name \"com.apple.secd\")\n")
	b.WriteString("  (global-name \"com.apple.coreservices.launchservicesd\")\n")
	b.WriteString("  (global-name \"com.apple.lsd.mapdb\")\n")
	b.WriteString("  (global-name \"com.apple.lsd.modifydb\")\n")
	b.WriteString("  (global-name \"com.apple.appleevents\")\n")
	b.WriteString("  (global-name \"com.apple.coreservices.appleevents\")\n")
	b.WriteString("  (global-name \"com.apple.pasteboard.1\")\n")
	b.WriteString(")\n")
	b.WriteString("; Block cross-process inspection/signaling, TIOCSTI keystroke injection (preserving TUI raw mode), and Docker socket escapes\n")
	b.WriteString("(deny process-info* (target others))\n")
	b.WriteString("(deny signal (target others))\n")
	b.WriteString("(deny file-ioctl (ioctl-command #x7472))\n")
	b.WriteString("(deny network-outbound\n")
	b.WriteString("  (literal \"/var/run/docker.sock\")\n")
	b.WriteString("  (literal \"/private/var/run/docker.sock\")\n")
	b.WriteString(")\n\n")

	// Restrict all writes to null/tty devices, isolated temp dir, and explicitly allowed write dirs.
	b.WriteString("; Default-deny filesystem writes outside explicit allowlist\n")
	b.WriteString("(deny file-write*)\n")
	b.WriteString("(allow file-write*\n")
	b.WriteString("  (literal \"/dev/null\")\n")
	b.WriteString("  (literal \"/dev/tty\")\n")
	b.WriteString("  (literal \"/dev/dtracehelper\")\n")
	if cfg.TempDir != "" {
		for _, p := range expandPathVariants(cfg.TempDir) {
			fmt.Fprintf(&b, "  (subpath %s)\n", quoteSBPL(p))
		}
	} else {
		b.WriteString("  (subpath \"/tmp\")\n")
		b.WriteString("  (subpath \"/private/tmp\")\n")
		if tmpDir := os.TempDir(); tmpDir != "" {
			for _, p := range expandPathVariants(tmpDir) {
				fmt.Fprintf(&b, "  (subpath %s)\n", quoteSBPL(p))
			}
		}
	}
	for _, dir := range cfg.AllowWriteDirs {
		for _, p := range expandPathVariants(dir) {
			fmt.Fprintf(&b, "  (subpath %s)\n", quoteSBPL(p))
		}
	}
	b.WriteString(")\n\n")

	// Default-deny reading user files under $HOME unless explicitly allowed via --allow-dir or --allow-write.
	if home != "" {
		b.WriteString("; Default-deny reading $HOME except metadata traversal and explicit --allow-dir / --allow-write\n")
		b.WriteString("(deny file-read*\n")
		for _, p := range expandPathVariants(home) {
			fmt.Fprintf(&b, "  (subpath %s)\n", quoteSBPL(p))
		}
		b.WriteString(")\n")
		b.WriteString("(allow file-read-metadata\n")
		for _, p := range expandPathVariants(home) {
			fmt.Fprintf(&b, "  (subpath %s)\n", quoteSBPL(p))
		}
		b.WriteString(")\n")
		readAllows := collectAllowPaths(cfg.AllowDirs, cfg.AllowWriteDirs, cfg.TempDir)
		if len(readAllows) > 0 {
			b.WriteString("(allow file-read*\n")
			for _, p := range readAllows {
				fmt.Fprintf(&b, "  (subpath %s)\n", quoteSBPL(p))
			}
			b.WriteString(")\n")
		}
		b.WriteString("\n")
	}

	// Block network egress/ingress, Unix sockets, and DNS resolver exfiltration if requested.
	if cfg.NoNet {
		b.WriteString("; Block remote network, Unix-domain sockets, and DNS resolver access\n")
		b.WriteString("(deny network-outbound (remote ip))\n")
		b.WriteString("(deny network-outbound (remote unix-socket))\n")
		b.WriteString("(deny network-outbound (literal \"/var/run/mDNSResponder\"))\n")
		b.WriteString("(deny mach-lookup\n")
		b.WriteString("  (global-name \"com.apple.dnssd.service\")\n")
		b.WriteString("  (global-name \"com.apple.SystemConfiguration.DNSConfiguration\")\n")
		b.WriteString(")\n")
		b.WriteString("(deny network-inbound)\n")
		if len(cfg.AllowLocalTCPPorts) > 0 {
			b.WriteString("; Allow connecting ONLY to agent-cage's local credential proxy port(s)\n")
			b.WriteString("(allow network-outbound\n")
			for _, port := range cfg.AllowLocalTCPPorts {
				if port > 0 && port <= 65535 {
					fmt.Fprintf(&b, "  (remote tcp \"localhost:%d\")\n", port)
				}
			}
			b.WriteString(")\n")
		}
		b.WriteString("\n")
	}

	// Block sensitive credential directories and files (placed last so denies always win).
	b.WriteString("; Block reads and writes to sensitive host credential stores and AI agent configs\n")
	denyPaths := collectDenyPaths(home, cfg.DenyReadDirs)
	if len(denyPaths) > 0 {
		b.WriteString("(deny file-read*\n")
		for _, p := range denyPaths {
			fmt.Fprintf(&b, "  (subpath %s)\n", quoteSBPL(p))
		}
		b.WriteString(")\n")
		b.WriteString("(deny file-write*\n")
		for _, p := range denyPaths {
			fmt.Fprintf(&b, "  (subpath %s)\n", quoteSBPL(p))
		}
		b.WriteString(")\n")
	}

	if !cfg.AllowEnvFiles {
		b.WriteString("\n; Block reading/writing .env* and .dev.vars files unless --allow-env-files is passed\n")
		fmt.Fprintf(&b, "(deny file-read* (regex #\"%s\"))\n", envFilePattern)
		fmt.Fprintf(&b, "(deny file-write* (regex #\"%s\"))\n", envFilePattern)
	}

	return b.String()
}

// BuildBwrapArgs builds Linux bubblewrap arguments with an isolated empty $HOME,
// namespace/capability hardening, DenyReadDirs masking, and .env file masking.
func BuildBwrapArgs(cfg Config, command string, args []string) []string {
	home := cfg.HomeDir
	if home == "" {
		home, _ = os.UserHomeDir()
	}

	bwrapArgs := []string{
		"--die-with-parent",
		"--new-session",
		"--unshare-pid",
		"--unshare-ipc",
		"--unshare-uts",
		"--cap-drop", "ALL",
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

	var mountedRoots []string
	for _, dir := range cfg.AllowDirs {
		abs, err := filepath.Abs(dir)
		if err != nil {
			continue
		}
		bwrapArgs = append(bwrapArgs, "--ro-bind", abs, abs)
		mountedRoots = append(mountedRoots, abs)
	}
	for _, dir := range cfg.AllowWriteDirs {
		abs, err := filepath.Abs(dir)
		if err != nil {
			continue
		}
		bwrapArgs = append(bwrapArgs, "--bind", abs, abs)
		mountedRoots = append(mountedRoots, abs)
	}

	// Re-mask sensitive credential paths and explicit --deny-read paths that fall within
	// any bind-mounted tree (including if a user passed --allow-dir $HOME).
	masked := map[string]bool{}
	maskPath := func(p string) {
		if masked[p] {
			return
		}
		fi, err := os.Stat(p)
		if err != nil {
			return
		}
		masked[p] = true
		if fi.IsDir() {
			bwrapArgs = append(bwrapArgs, "--tmpfs", p)
		} else {
			bwrapArgs = append(bwrapArgs, "--ro-bind", "/dev/null", p)
		}
	}

	for _, dp := range collectDenyPaths(home, cfg.DenyReadDirs) {
		if isUnderAnyRoot(dp, mountedRoots) {
			maskPath(dp)
		}
	}

	// Mask .env* and .dev.vars files inside mounted directories unless --allow-env-files is set.
	if !cfg.AllowEnvFiles {
		for _, envPath := range findSensitiveEnvFiles(mountedRoots, 4, 256) {
			maskPath(envPath)
		}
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
// OS sandbox, along with a cleanup callback to remove temporary sandbox artifacts.
func PrepareCommand(cfg Config, command string, args []string) (*exec.Cmd, Mode, func(), error) {
	if strings.TrimSpace(command) == "" {
		return nil, "", nil, fmt.Errorf("target command must not be empty")
	}
	if strings.HasPrefix(command, "-") {
		return nil, "", nil, fmt.Errorf("invalid target command %q: must not start with '-'", command)
	}
	if err := ValidatePaths(cfg); err != nil {
		return nil, "", nil, err
	}

	resolved, err := ResolveMode(cfg.Mode)
	if err != nil {
		return nil, "", nil, err
	}

	var cleanups []func()
	cleanup := func() {
		for i := len(cleanups) - 1; i >= 0; i-- {
			cleanups[i]()
		}
	}

	var cmd *exec.Cmd
	var childTmpDir string

	switch resolved {
	case ModeSeatbelt:
		if cfg.TempDir == "" {
			td, err := os.MkdirTemp("", "agent-cage-tmp-*")
			if err != nil {
				return nil, "", nil, fmt.Errorf("create isolated temp dir: %w", err)
			}
			childTmpDir = td
			cfg.TempDir = td
			cleanups = append(cleanups, func() { _ = os.RemoveAll(td) })
		}

		profile := BuildSeatbeltProfile(cfg)
		tmpFile, err := os.CreateTemp("", "agent-cage-*.sb")
		if err != nil {
			cleanup()
			return nil, "", nil, fmt.Errorf("create seatbelt profile: %w", err)
		}
		profilePath := tmpFile.Name()
		if _, err := tmpFile.WriteString(profile); err != nil {
			tmpFile.Close()
			os.Remove(profilePath)
			cleanup()
			return nil, "", nil, fmt.Errorf("write seatbelt profile: %w", err)
		}
		if err := tmpFile.Close(); err != nil {
			os.Remove(profilePath)
			cleanup()
			return nil, "", nil, err
		}
		cleanups = append(cleanups, func() { _ = os.Remove(profilePath) })

		sbArgs := make([]string, 0, len(args)+4)
		sbArgs = append(sbArgs, "-f", profilePath, "--", command)
		sbArgs = append(sbArgs, args...)
		cmd = exec.Command("/usr/bin/sandbox-exec", sbArgs...)

	case ModeBwrap:
		if cfg.NoNet && len(cfg.AllowLocalTCPPorts) > 0 {
			return nil, "", nil, fmt.Errorf("--no-net cannot be combined with --proxy-secret on Linux bubblewrap because --unshare-net isolates loopback; omit --no-net on Linux to use domain-bound proxy allowlisting")
		}
		bwrapArgs := BuildBwrapArgs(cfg, command, args)
		cmd = exec.Command("bwrap", bwrapArgs...)

	case ModeOff:
		cmd = exec.Command(command, args...)
	}

	if cfg.WorkDir != "" {
		cmd.Dir = cfg.WorkDir
	}
	injected := make(map[string]string, len(cfg.InjectedSecrets)+1)
	for k, v := range cfg.InjectedSecrets {
		injected[k] = v
	}
	if childTmpDir != "" {
		injected["TMPDIR"] = childTmpDir
	}
	cmd.Env = ScrubEnv(os.Environ(), cfg.PassEnv, injected)

	return cmd, resolved, cleanup, nil
}

// ValidatePaths rejects paths that contain an ASCII control character, either as given or
// where a symlink leads. quoteSBPL drops those characters, so the macOS sandbox would apply
// its rules to a different path from the one that was checked.
func ValidatePaths(cfg Config) error {
	check := func(label, p string) error {
		for _, v := range append(expandPathVariants(p), p) {
			if strings.ContainsFunc(v, isASCIIControl) {
				return fmt.Errorf("invalid %s path: contains control character", label)
			}
		}
		return nil
	}
	home := cfg.HomeDir
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	if err := check("home", home); err != nil {
		return err
	}
	if err := check("workdir", cfg.WorkDir); err != nil {
		return err
	}
	if err := check("tempdir", cfg.TempDir); err != nil {
		return err
	}
	for _, p := range cfg.AllowDirs {
		if err := check("allow-dir", p); err != nil {
			return err
		}
	}
	for _, p := range cfg.AllowWriteDirs {
		if err := check("allow-write", p); err != nil {
			return err
		}
	}
	for _, p := range cfg.DenyReadDirs {
		if err := check("deny-read", p); err != nil {
			return err
		}
	}
	return nil
}

func isASCIIControl(r rune) bool {
	return r < 0x20 || r == 0x7f
}

// quoteSBPL formats s as a strict TinyScheme/SBPL string literal, stripping any
// ASCII control characters so untrusted path characters cannot break profile syntax.
func quoteSBPL(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			continue
		}
		if c == '\\' || c == '"' {
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	}
	b.WriteByte('"')
	return b.String()
}

func collectAllowPaths(allowDirs, allowWriteDirs []string, tempDir string) []string {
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
	for _, d := range allowDirs {
		add(d)
	}
	for _, d := range allowWriteDirs {
		add(d)
	}
	if tempDir != "" {
		add(tempDir)
	}
	sort.Strings(out)
	return out
}

func isUnderAnyRoot(path string, roots []string) bool {
	cleanP := filepath.Clean(path)
	for _, root := range roots {
		cleanR := filepath.Clean(root)
		if cleanP == cleanR {
			return true
		}
		if strings.HasPrefix(cleanP, cleanR+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// envFilePattern is the Seatbelt regex equivalent of IsEnvFileName. Seatbelt ignored letter
// case when tested on macOS 27; TestLiveSandboxBlocksEnvFileVariants covers upper-case names.
const envFilePattern = `(^|/)(\.env[^/]*|\.dev\.vars)$`

// IsEnvFileName reports whether the sandbox blocks a file with this base name by default:
// any name starting with ".env" (.env, .env.local, .envrc, .env-production) or .dev.vars,
// in any letter case. Templates such as .env.example are blocked too, because nothing
// guarantees that they hold no real values.
func IsEnvFileName(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasPrefix(lower, ".env") || lower == ".dev.vars"
}

func findSensitiveEnvFiles(roots []string, maxDepth, maxFiles int) []string {
	var out []string
	seen := map[string]bool{}
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		if depth > maxDepth || len(out) >= maxFiles {
			return
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range entries {
			if len(out) >= maxFiles {
				return
			}
			name := e.Name()
			full := filepath.Join(dir, name)
			if e.IsDir() {
				if name == ".git" || name == "node_modules" || name == "vendor" {
					continue
				}
				walk(full, depth+1)
				continue
			}
			if IsEnvFileName(name) {
				if !seen[full] {
					seen[full] = true
					out = append(out, full)
				}
			}
		}
	}
	for _, r := range roots {
		walk(r, 0)
	}
	sort.Strings(out)
	return out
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
