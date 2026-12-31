package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/raimisboss/agent-cage/internal/auditcfg"
	"github.com/raimisboss/agent-cage/internal/auditlog"
	"github.com/raimisboss/agent-cage/internal/credproxy"
	"github.com/raimisboss/agent-cage/internal/mcp"
	"github.com/raimisboss/agent-cage/internal/pin"
	"github.com/raimisboss/agent-cage/internal/sandbox"
	"github.com/raimisboss/agent-cage/internal/secrets"
)

var version = "0.4.2"

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func main() {
	if wrapsAProgram(os.Args[1:]) {
		if err := hideStartupEnv(); err != nil {
			fmt.Fprintf(os.Stderr, "[agent-cage] refusing to start: %v\n", err)
			os.Exit(2)
		}
	}
	os.Exit(run(os.Args[1:]))
}

// wrapsAProgram reports whether the command starts a program in the sandbox.
func wrapsAProgram(args []string) bool {
	return len(args) > 0 && (args[0] == "run" || args[0] == "wrap")
}

func run(args []string) int {
	if len(args) == 0 {
		printUsage(os.Stderr)
		return 1
	}

	switch args[0] {
	case "run":
		return runAgent(args[1:])
	case "wrap":
		return runWrap(args[1:])
	case "audit":
		return runAudit(args[1:])
	case "secret":
		return runSecret(args[1:])
	case "pin":
		return runPin(args[1:])
	case "version", "-v", "--version":
		mode, desc := sandbox.DetectCapability()
		fmt.Printf("agent-cage %s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
		fmt.Printf("sandbox: %s (%s)\n", mode, desc)
		return 0
	case "help", "-h", "--help":
		printUsage(os.Stdout)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", args[0])
		printUsage(os.Stderr)
		return 1
	}
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `agent-cage – local-first, zero-surveillance security boundary for AI coding agents and MCP servers

Usage:
  agent-cage run [flags] -- <agent-command> [args...]
  agent-cage wrap [flags] -- <mcp-command> [args...]
  agent-cage audit [--dir <path>] [--repo-only] [--json] [--fail-on-high]
  agent-cage secret <set|list|delete> [name]
  agent-cage pin <list|show|reset> [server-name]
  agent-cage version

Examples:
  agent-cage audit
  agent-cage secret set github-pat
  agent-cage run --workspace . --no-net --proxy-secret GITHUB_TOKEN=github-pat@api.github.com -- claude
  agent-cage wrap --name github --allow-dir . --no-net --proxy-secret GITHUB_TOKEN=github-pat@api.github.com --deny-tool "delete_*" -- your-mcp-server
`)
}

// setupCredProxy resolves --proxy-secret and --allow-host flags, starts the local
// domain-bound credential proxy if needed, and returns child env vars, real secrets
// (for defense-in-depth output redaction), extra allow-dir (certDir), allowed local port,
// and a cleanup callback.
func setupCredProxy(
	serverName string,
	proxySecretSpecs []string,
	allowHosts []string,
	store secrets.Store,
	logger *auditlog.Logger,
) (
	childEnv map[string]string,
	realSecrets map[string]string,
	certDir string,
	proxyPort int,
	cleanup func(),
	err error,
) {
	cleanup = func() {}
	if len(proxySecretSpecs) == 0 && len(allowHosts) == 0 {
		return nil, nil, "", 0, cleanup, nil
	}

	bindings := make([]credproxy.Binding, 0, len(proxySecretSpecs))
	realSecrets = make(map[string]string, len(proxySecretSpecs))
	for _, spec := range proxySecretSpecs {
		b, bErr := credproxy.ParseBindingSpec(spec, store)
		if bErr != nil {
			return nil, nil, "", 0, cleanup, bErr
		}
		bindings = append(bindings, b)
		realSecrets[b.EnvVar] = b.SecretValue
	}
	for _, h := range allowHosts {
		if _, hErr := credproxy.ValidateHost(h); hErr != nil {
			return nil, nil, "", 0, cleanup, fmt.Errorf("invalid --allow-host %q: %w", h, hErr)
		}
	}

	certDir, err = os.MkdirTemp("", "agent-cage-ca-*")
	if err != nil {
		return nil, nil, "", 0, cleanup, fmt.Errorf("create ephemeral CA dir: %w", err)
	}
	cp, err := credproxy.Start(credproxy.Config{
		ServerName: serverName,
		Bindings:   bindings,
		AllowHosts: allowHosts,
		Audit:      logger,
		LogWriter:  os.Stderr,
	}, certDir)
	if err != nil {
		_ = os.RemoveAll(certDir)
		return nil, nil, "", 0, cleanup, fmt.Errorf("start credential proxy: %w", err)
	}

	cleanup = func() {
		cp.Shutdown()
		_ = os.RemoveAll(certDir)
	}
	return cp.ChildEnv(), realSecrets, certDir, cp.Port(), cleanup, nil
}

func runAgent(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var (
		name          = fs.String("name", "", "logical name used in audit logs")
		workspace     = fs.String("workspace", ".", "workspace directory mounted read/write (empty to disable default workspace mount)")
		sandboxMode   = fs.String("sandbox", string(sandbox.ModeAuto), "OS sandbox mode: auto, seatbelt, bwrap, off")
		noNet         = fs.Bool("no-net", false, "block direct network access (on macOS, still permits agent-cage --proxy-secret loopback proxy)")
		allowEnvFiles = fs.Bool("allow-env-files", false, "allow the wrapped agent to read .env* / .dev.vars files (blocked by default)")
		redactOutput  = fs.Bool("redact-output", false, "pipe stdout/stderr through secret redactor (disables direct TTY passthrough)")
		auditLogPath  = fs.String("audit-log", auditlog.DefaultPath(), "path to local JSONL audit log (empty to disable)")

		allowDirs        stringList
		allowWriteDirs   stringList
		denyReadDirs     stringList
		passEnv          stringList
		secretSpecs      stringList
		proxySecretSpecs stringList
		allowHosts       stringList
	)

	fs.Var(&allowDirs, "allow-dir", "extra directory readable by the wrapped agent (repeatable)")
	fs.Var(&allowWriteDirs, "allow-write", "extra directory writable by the wrapped agent (repeatable)")
	fs.Var(&denyReadDirs, "deny-read", "extra directory blocked from reads (repeatable)")
	fs.Var(&passEnv, "pass-env", "host environment variable name to pass through after scrubbing (repeatable)")
	fs.Var(&secretSpecs, "secret", "inject raw secret into child env: ENV_VAR=keychain-name or ENV_VAR=env:HOST_VAR (repeatable)")
	fs.Var(&proxySecretSpecs, "proxy-secret", "domain-bound secret via local proxy (child gets placeholder only): ENV_VAR=source@host (repeatable)")
	fs.Var(&allowHosts, "allow-host", "extra non-secret hostname allowed through the local proxy (repeatable)")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		fmt.Fprintln(os.Stderr, "agent-cage run: missing target command after `--`")
		return 2
	}
	// Check the folders before reading any secret.
	home, err := homeDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if err := sandbox.ValidatePaths(sandbox.Config{
		HomeDir:        home,
		WorkDir:        *workspace,
		AllowDirs:      allowDirs,
		AllowWriteDirs: allowWriteDirs,
		DenyReadDirs:   denyReadDirs,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "[agent-cage] %v\n", err)
		return 2
	}
	workDir := ""
	if strings.TrimSpace(*workspace) != "" {
		absWS, absErr := filepath.Abs(*workspace)
		if absErr != nil {
			fmt.Fprintf(os.Stderr, "[agent-cage] invalid --workspace: %v\n", absErr)
			return 2
		}
		if refusal := homeRefusal("--workspace", home, absWS); refusal != "" {
			fmt.Fprintln(os.Stderr, refusal)
			return 2
		}
		workDir = absWS
	}
	for _, dir := range allowDirs {
		if refusal := homeRefusal("--allow-dir", home, dir); refusal != "" {
			fmt.Fprintln(os.Stderr, refusal)
			return 2
		}
	}
	for _, dir := range allowWriteDirs {
		if refusal := homeRefusal("--allow-write", home, dir); refusal != "" {
			fmt.Fprintln(os.Stderr, refusal)
			return 2
		}
	}
	targetCmd := cmdArgs[0]
	targetArgs := cmdArgs[1:]

	agentName := *name
	if agentName == "" {
		agentName = defaultServerName(targetCmd, targetArgs)
	}

	logger := auditlog.New(*auditLogPath)
	store := secrets.DefaultOSStore()

	injectedEnv := make(map[string]string, len(secretSpecs))
	redactMap := make(map[string]string, len(secretSpecs)+len(proxySecretSpecs))
	for _, spec := range secretSpecs {
		envName, val, err := secrets.ResolveSpec(spec, store)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[agent-cage] failed to resolve --secret %q: %v\n", spec, err)
			return 1
		}
		injectedEnv[envName] = val
		redactMap[envName] = val
	}

	proxyEnv, proxyRealSecrets, certDir, proxyPort, proxyCleanup, err := setupCredProxy(agentName, proxySecretSpecs, allowHosts, store, logger)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[agent-cage] %v\n", err)
		return 1
	}
	defer proxyCleanup()
	for k, v := range proxyEnv {
		injectedEnv[k] = v
	}
	for k, v := range proxyRealSecrets {
		redactMap[k] = v
	}

	finalAllowDirs := append([]string(nil), allowDirs...)
	if certDir != "" {
		finalAllowDirs = append(finalAllowDirs, certDir)
	}
	finalWriteDirs := append([]string(nil), allowWriteDirs...)
	if workDir != "" {
		finalWriteDirs = append(finalWriteDirs, workDir)
	}
	if len(allowHosts) > 0 && !*noNet {
		fmt.Fprintln(os.Stderr, "[agent-cage] WARNING: --allow-host without --no-net does not block direct outbound connections")
	}

	var allowLocalPorts []int
	if proxyPort > 0 {
		allowLocalPorts = []int{proxyPort}
	}

	sbCfg := sandbox.Config{
		Mode:               sandbox.Mode(*sandboxMode),
		AllowDirs:          finalAllowDirs,
		AllowWriteDirs:     finalWriteDirs,
		DenyReadDirs:       denyReadDirs,
		NoNet:              *noNet,
		AllowEnvFiles:      *allowEnvFiles,
		PassEnv:            passEnv,
		InjectedSecrets:    injectedEnv,
		WorkDir:            workDir,
		AllowLocalTCPPorts: allowLocalPorts,
	}

	cmd, resolvedMode, cleanup, err := sandbox.PrepareCommand(sbCfg, targetCmd, targetArgs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[agent-cage] sandbox setup failed: %v\n", err)
		return 1
	}
	defer cleanup()

	if resolvedMode == sandbox.ModeOff {
		fmt.Fprintf(os.Stderr, "[agent-cage] WARNING: running %q with --sandbox=off (OS isolation disabled)\n", agentName)
	}

	var copyDone chan struct{}
	if *redactOutput {
		cmd.Stdin = os.Stdin
		outPipe, err := cmd.StdoutPipe()
		if err != nil {
			fmt.Fprintf(os.Stderr, "[agent-cage] stdout pipe failed: %v\n", err)
			return 1
		}
		errPipe, err := cmd.StderrPipe()
		if err != nil {
			fmt.Fprintf(os.Stderr, "[agent-cage] stderr pipe failed: %v\n", err)
			return 1
		}
		if err := cmd.Start(); err != nil {
			fmt.Fprintf(os.Stderr, "[agent-cage] failed to start %q: %v\n", targetCmd, err)
			return 1
		}
		redactor := secrets.NewRedactor(redactMap)
		streamProxy := mcp.NewProxy(mcp.ProxyConfig{
			ServerName: agentName,
			Redactor:   redactor,
			Audit:      logger,
			LogWriter:  os.Stderr,
		})
		copyDone = make(chan struct{})
		go func() {
			doneOut := make(chan struct{})
			go func() {
				streamProxy.CopyAndRedactStderr(outPipe, os.Stdout)
				close(doneOut)
			}()
			streamProxy.CopyAndRedactStderr(errPipe, os.Stderr)
			<-doneOut
			close(copyDone)
		}()
	} else {
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			fmt.Fprintf(os.Stderr, "[agent-cage] failed to start %q: %v\n", targetCmd, err)
			return 1
		}
	}

	_ = logger.Log(auditlog.Event{
		Server:   agentName,
		Action:   "run_start",
		Decision: "started",
		Metadata: map[string]string{
			"sandbox":     string(resolvedMode),
			"command":     filepath.Base(targetCmd),
			"no_net":      fmt.Sprintf("%v", *noNet),
			"cred_proxy":  fmt.Sprintf("%v", proxyPort > 0),
			"redact_pipe": fmt.Sprintf("%v", *redactOutput),
		},
	})

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		for sig := range sigCh {
			if cmd.Process != nil {
				_ = cmd.Process.Signal(sig)
			}
		}
	}()

	if copyDone != nil {
		<-copyDone
	}
	waitErr := cmd.Wait()
	signal.Stop(sigCh)

	if waitErr != nil {
		var ee interface{ ExitCode() int }
		if errors.As(waitErr, &ee) {
			return ee.ExitCode()
		}
		return 1
	}
	return 0
}

func runWrap(args []string) int {
	fs := flag.NewFlagSet("wrap", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var (
		name           = fs.String("name", "", "logical MCP server name used for schema pinning and audit logs")
		sandboxMode    = fs.String("sandbox", string(sandbox.ModeAuto), "OS sandbox mode: auto, seatbelt, bwrap, off")
		noNet          = fs.Bool("no-net", false, "block outbound and inbound remote network access")
		allowEnvFiles  = fs.Bool("allow-env-files", false, "allow the wrapped server to read .env files (blocked by default)")
		pinMode        = fs.String("pin-mode", string(pin.ModeTOFU), "tool schema pinning mode: tofu, strict, off")
		pinFile        = fs.String("pin-file", "", "custom path for tool-schema pin file (default: ~/.config/agent-cage/pins/<name>.json)")
		blockPoisoning = fs.Bool("block-poisoning", true, "block suspected tool-poisoning prompt-injection payloads in tools/list")
		auditLogPath   = fs.String("audit-log", auditlog.DefaultPath(), "path to local JSONL audit log (empty to disable)")
		workDir        = fs.String("workdir", "", "working directory for the wrapped MCP server")

		allowDirs        stringList
		allowWriteDirs   stringList
		denyReadDirs     stringList
		passEnv          stringList
		secretSpecs      stringList
		proxySecretSpecs stringList
		allowHosts       stringList
		allowTools       stringList
		denyTools        stringList
	)

	fs.Var(&allowDirs, "allow-dir", "directory readable by the wrapped MCP server (repeatable)")
	fs.Var(&allowWriteDirs, "allow-write", "directory writable by the wrapped MCP server (repeatable)")
	fs.Var(&denyReadDirs, "deny-read", "extra directory blocked from reads (repeatable)")
	fs.Var(&passEnv, "pass-env", "host environment variable name to pass through after scrubbing (repeatable)")
	fs.Var(&secretSpecs, "secret", "inject secret into child env: ENV_VAR=keychain-name or ENV_VAR=env:HOST_VAR (repeatable)")
	fs.Var(&proxySecretSpecs, "proxy-secret", "domain-bound secret via local proxy (child gets placeholder only): ENV_VAR=source@host (repeatable)")
	fs.Var(&allowHosts, "allow-host", "extra non-secret hostname allowed through the local proxy (repeatable)")
	fs.Var(&allowTools, "allow-tool", "glob pattern of allowed MCP tool names (repeatable; default allows all not denied)")
	fs.Var(&denyTools, "deny-tool", "glob pattern of denied MCP tool names (repeatable)")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		fmt.Fprintln(os.Stderr, "agent-cage wrap: missing target command after `--`")
		return 2
	}
	// Check the folders before reading any secret.
	home, err := homeDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if err := sandbox.ValidatePaths(sandbox.Config{
		HomeDir:        home,
		WorkDir:        *workDir,
		AllowDirs:      allowDirs,
		AllowWriteDirs: allowWriteDirs,
		DenyReadDirs:   denyReadDirs,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "[agent-cage] %v\n", err)
		return 2
	}
	for _, dir := range allowDirs {
		if refusal := homeRefusal("--allow-dir", home, dir); refusal != "" {
			fmt.Fprintln(os.Stderr, refusal)
			return 2
		}
	}
	for _, dir := range allowWriteDirs {
		if refusal := homeRefusal("--allow-write", home, dir); refusal != "" {
			fmt.Fprintln(os.Stderr, refusal)
			return 2
		}
	}
	targetCmd := cmdArgs[0]
	targetArgs := cmdArgs[1:]

	serverName := *name
	if serverName == "" {
		serverName = defaultServerName(targetCmd, targetArgs)
	}

	resolvedPinPath := *pinFile
	if resolvedPinPath == "" {
		resolvedPinPath = pin.PinPathFor(pin.DefaultDir(), serverName)
	}

	logger := auditlog.New(*auditLogPath)

	// Resolve secrets from OS keychain or explicit env:HOST_VAR references.
	store := secrets.DefaultOSStore()
	injectedSecrets := make(map[string]string, len(secretSpecs))
	redactSecrets := make(map[string]string, len(secretSpecs)+len(proxySecretSpecs))
	for _, spec := range secretSpecs {
		envName, val, err := secrets.ResolveSpec(spec, store)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[agent-cage] failed to resolve --secret %q: %v\n", spec, err)
			return 1
		}
		injectedSecrets[envName] = val
		redactSecrets[envName] = val
	}

	proxyEnv, proxyRealSecrets, certDir, proxyPort, proxyCleanup, err := setupCredProxy(serverName, proxySecretSpecs, allowHosts, store, logger)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[agent-cage] %v\n", err)
		return 1
	}
	defer proxyCleanup()
	for k, v := range proxyEnv {
		injectedSecrets[k] = v
	}
	for k, v := range proxyRealSecrets {
		redactSecrets[k] = v
	}

	finalAllowDirs := append([]string(nil), allowDirs...)
	if certDir != "" {
		finalAllowDirs = append(finalAllowDirs, certDir)
	}
	var allowLocalPorts []int
	if proxyPort > 0 {
		allowLocalPorts = []int{proxyPort}
	}

	if len(allowHosts) > 0 && !*noNet {
		fmt.Fprintln(os.Stderr, "[agent-cage] WARNING: --allow-host without --no-net does not block direct outbound connections")
	}

	sbCfg := sandbox.Config{
		Mode:               sandbox.Mode(*sandboxMode),
		AllowDirs:          finalAllowDirs,
		AllowWriteDirs:     allowWriteDirs,
		DenyReadDirs:       denyReadDirs,
		NoNet:              *noNet,
		AllowEnvFiles:      *allowEnvFiles,
		PassEnv:            passEnv,
		InjectedSecrets:    injectedSecrets,
		WorkDir:            *workDir,
		AllowLocalTCPPorts: allowLocalPorts,
	}

	cmd, resolvedMode, cleanup, err := sandbox.PrepareCommand(sbCfg, targetCmd, targetArgs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[agent-cage] sandbox setup failed: %v\n", err)
		return 1
	}
	defer cleanup()

	childIn, err := cmd.StdinPipe()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[agent-cage] child stdin pipe failed: %v\n", err)
		return 1
	}
	childOut, err := cmd.StdoutPipe()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[agent-cage] child stdout pipe failed: %v\n", err)
		return 1
	}
	childErr, err := cmd.StderrPipe()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[agent-cage] child stderr pipe failed: %v\n", err)
		return 1
	}

	if resolvedMode == sandbox.ModeOff {
		fmt.Fprintf(os.Stderr, "[agent-cage] WARNING: running %q with --sandbox=off (OS isolation disabled)\n", serverName)
	}

	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "[agent-cage] failed to start wrapped server %q: %v\n", targetCmd, err)
		return 1
	}

	_ = logger.Log(auditlog.Event{
		Server:   serverName,
		Action:   "start",
		Decision: "started",
		Metadata: map[string]string{
			"sandbox": string(resolvedMode),
			"command": filepath.Base(targetCmd),
			"no_net":  fmt.Sprintf("%v", *noNet),
		},
	})

	// Forward termination signals to the child process cleanly.
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		for sig := range sigCh {
			if cmd.Process != nil {
				_ = cmd.Process.Signal(sig)
			}
		}
	}()

	proxy := mcp.NewProxy(mcp.ProxyConfig{
		ServerName:     serverName,
		PinPath:        resolvedPinPath,
		PinMode:        pin.Mode(*pinMode),
		BlockPoisoning: *blockPoisoning,
		AllowTools:     allowTools,
		DenyTools:      denyTools,
		Redactor:       secrets.NewRedactor(redactSecrets),
		Audit:          logger,
		LogWriter:      os.Stderr,
	})

	stderrDone := make(chan struct{})
	go func() {
		proxy.CopyAndRedactStderr(childErr, os.Stderr)
		close(stderrDone)
	}()

	proxyErr := proxy.Run(os.Stdin, os.Stdout, childIn, childOut)
	if cmd.Process != nil {
		_ = cmd.Process.Signal(syscall.SIGTERM)
	}
	<-stderrDone
	waitErr := cmd.Wait()
	signal.Stop(sigCh)

	if proxyErr != nil && !errors.Is(proxyErr, io.EOF) {
		fmt.Fprintf(os.Stderr, "[agent-cage] proxy error: %v\n", proxyErr)
	}
	if waitErr != nil {
		var ee interface{ ExitCode() int }
		if errors.As(waitErr, &ee) {
			return ee.ExitCode()
		}
		return 1
	}
	return 0
}

// homeDir returns the home directory. The sandbox protects the home directory only if it
// knows where it is, so a missing or relative HOME is an error.
func homeDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return "", errors.New("[agent-cage] refusing to start: set HOME to the full path of your home folder, so that the sandbox can protect it")
	}
	return filepath.Clean(home), nil
}

// exposesHome reports whether dir is the home directory or a directory that contains it.
// It cleans dir as the sandbox does, so home/missing/.. counts as home. It then compares
// names and the directories themselves, so symlinks and different letter case don't get
// around it, and a home directory that doesn't exist yet is still recognised.
func exposesHome(home, dir string) bool {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return true
	}
	dirInfo, statErr := os.Stat(abs)
	homes := []string{home}
	if resolved, err := filepath.EvalSymlinks(home); err == nil && resolved != home {
		homes = append(homes, resolved)
	}
	for _, p := range homes {
		for {
			if p == abs {
				return true
			}
			if info, err := os.Stat(p); err == nil && statErr == nil && os.SameFile(info, dirInfo) {
				return true
			}
			parent := filepath.Dir(p)
			if parent == p {
				break
			}
			p = parent
		}
	}
	return false
}

// homeRefusal returns the reason to refuse dir for flagName, or "" if dir is safe to allow.
func homeRefusal(flagName, home, dir string) string {
	exposed := exposesHome(home, dir)
	if !exposed {
		var err error
		if exposed, err = mountExposesHome(home, dir); err != nil {
			return fmt.Sprintf("[agent-cage] refusing %s: can't check whether the folder exposes $HOME through another mount: %v", flagName, err)
		}
	}
	if exposed {
		return fmt.Sprintf("[agent-cage] refusing %s set to $HOME or a folder that contains it, directly or through another mount (pass a specific project directory instead)", flagName)
	}
	return ""
}

func defaultServerName(targetCmd string, targetArgs []string) string {
	base := filepath.Base(targetCmd)
	if len(targetArgs) == 0 {
		return base
	}
	h := sha256.New()
	h.Write([]byte(targetCmd))
	for _, a := range targetArgs {
		h.Write([]byte{0})
		h.Write([]byte(a))
	}
	return fmt.Sprintf("%s-%s", base, hex.EncodeToString(h.Sum(nil)[:4]))
}

func runAudit(args []string) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	dir := fs.String("dir", ".", "project directory to scan for MCP configs and agent ignore files")
	repoOnly := fs.Bool("repo-only", false, "scan only the project directory (skip global user configs in $HOME)")
	asJSON := fs.Bool("json", false, "output structured JSON report")
	failOnHigh := fs.Bool("fail-on-high", false, "exit with code 2 if any CRITICAL or HIGH finding is detected")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	absDir, err := filepath.Abs(*dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid --dir: %v\n", err)
		return 2
	}

	rep := auditcfg.Run(auditcfg.Options{
		ProjectDir: absDir,
		RepoOnly:   *repoOnly,
	})

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		fmt.Print(rep.FormatText())
	}

	if *failOnHigh && (rep.Counts.Critical > 0 || rep.Counts.High > 0) {
		return 2
	}
	return 0
}

func runSecret(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "Usage: agent-cage secret <set|list|delete> [name]")
		return 2
	}
	store := secrets.DefaultOSStore()

	switch args[0] {
	case "set":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "Usage: agent-cage secret set <name>")
			return 2
		}
		name := args[1]
		var value string
		if fi, err := os.Stdin.Stat(); err == nil && (fi.Mode()&os.ModeCharDevice) == 0 {
			// Piped stdin: read secret cleanly without trailing newline.
			data, err := io.ReadAll(os.Stdin)
			if err != nil {
				fmt.Fprintf(os.Stderr, "read stdin failed: %v\n", err)
				return 1
			}
			value = strings.TrimRight(string(data), "\r\n")
		} else {
			var err error
			value, err = readSecretNoEcho(fmt.Sprintf("Enter secret value for %q (hidden, press Enter): ", name))
			if err != nil {
				fmt.Fprintf(os.Stderr, "read input failed: %v\n", err)
				return 1
			}
		}
		if value == "" {
			fmt.Fprintln(os.Stderr, "aborted: empty secret value")
			return 1
		}
		if err := store.Set(name, value); err != nil {
			fmt.Fprintf(os.Stderr, "failed to save secret: %v\n", err)
			return 1
		}
		fmt.Printf("Stored secret %q in OS keychain.\n", name)
		return 0

	case "list":
		items, err := store.List()
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to list secrets: %v\n", err)
			return 1
		}
		if len(items) == 0 {
			fmt.Println("No secrets stored.")
			return 0
		}
		for _, item := range items {
			fmt.Printf("%-30s updated %s\n", item.Name, item.UpdatedAt)
		}
		return 0

	case "delete", "rm":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "Usage: agent-cage secret delete <name>")
			return 2
		}
		if err := store.Delete(args[1]); err != nil {
			fmt.Fprintf(os.Stderr, "failed to delete secret: %v\n", err)
			return 1
		}
		fmt.Printf("Deleted secret %q.\n", args[1])
		return 0

	default:
		fmt.Fprintf(os.Stderr, "unknown secret subcommand %q (expected set, list, delete)\n", args[0])
		return 2
	}
}

func runPin(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "Usage: agent-cage pin <list|show|reset> [server-name]")
		return 2
	}
	pinDir := pin.DefaultDir()

	switch args[0] {
	case "list":
		entries, err := os.ReadDir(pinDir)
		if errors.Is(err, os.ErrNotExist) {
			fmt.Println("No pinned MCP servers.")
			return 0
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to read pin directory: %v\n", err)
			return 1
		}
		found := 0
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			rec, err := pin.Load(filepath.Join(pinDir, e.Name()))
			if err != nil {
				continue
			}
			found++
			short := rec.ToolsetHash
			if len(short) > 12 {
				short = short[:12]
			}
			fmt.Printf("%-24s %2d tool(s)  sha256:%s  pinned %s\n", rec.ServerName, len(rec.Tools), short, rec.PinnedAt)
		}
		if found == 0 {
			fmt.Println("No pinned MCP servers.")
		}
		return 0

	case "show":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "Usage: agent-cage pin show <server-name>")
			return 2
		}
		p := pin.PinPathFor(pinDir, args[1])
		rec, err := pin.Load(p)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to load pin for %q: %v\n", args[1], err)
			return 1
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rec)
		return 0

	case "reset":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "Usage: agent-cage pin reset <server-name>")
			return 2
		}
		p := pin.PinPathFor(pinDir, args[1])
		if err := os.Remove(p); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				fmt.Printf("No pin file existed for %q.\n", args[1])
				return 0
			}
			fmt.Fprintf(os.Stderr, "failed to remove pin: %v\n", err)
			return 1
		}
		fmt.Printf("Reset pin for %q. The next clean tools/list will re-pin it.\n", args[1])
		return 0

	default:
		fmt.Fprintf(os.Stderr, "unknown pin subcommand %q (expected list, show, reset)\n", args[0])
		return 2
	}
}

// readSecretNoEcho reads a secret line from an interactive TTY with terminal echo disabled
// using standard POSIX stty (zero external dependencies) and always restores echo on exit or Ctrl-C.
func readSecretNoEcho(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)

	tty, ttyErr := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if ttyErr == nil {
		defer tty.Close()
		setEcho := func(enabled bool) {
			arg := "-echo"
			if enabled {
				arg = "echo"
			}
			c := exec.Command("stty", arg)
			c.Stdin = tty
			_ = c.Run()
		}
		setEcho(false)
		defer func() {
			setEcho(true)
			fmt.Fprintln(os.Stderr)
		}()

		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		done := make(chan struct{})
		defer func() {
			signal.Stop(sigCh)
			close(done)
		}()
		go func() {
			select {
			case <-sigCh:
				setEcho(true)
				fmt.Fprintln(os.Stderr)
				os.Exit(130)
			case <-done:
			}
		}()

		reader := bufio.NewReader(tty)
		line, err := reader.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		return strings.TrimRight(line, "\r\n"), nil
	}

	// Fallback if /dev/tty is unavailable.
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}
