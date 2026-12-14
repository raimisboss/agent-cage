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
	"github.com/raimisboss/agent-cage/internal/mcp"
	"github.com/raimisboss/agent-cage/internal/pin"
	"github.com/raimisboss/agent-cage/internal/sandbox"
	"github.com/raimisboss/agent-cage/internal/secrets"
)

const version = "0.1.0-dev"

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		printUsage(os.Stderr)
		return 1
	}

	switch args[0] {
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
  agent-cage wrap [flags] -- <mcp-command> [args...]
  agent-cage audit [--dir <path>] [--repo-only] [--json] [--fail-on-high]
  agent-cage secret <set|list|delete> [name]
  agent-cage pin <list|show|reset> [server-name]
  agent-cage version

Examples:
  agent-cage audit
  agent-cage secret set github-pat
  agent-cage wrap --name github --allow-dir . --secret GITHUB_TOKEN=github-pat --deny-tool "delete_*" -- npx -y @modelcontextprotocol/server-github
`)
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

		allowDirs      stringList
		allowWriteDirs stringList
		denyReadDirs   stringList
		passEnv        stringList
		secretSpecs    stringList
		allowTools     stringList
		denyTools      stringList
	)

	fs.Var(&allowDirs, "allow-dir", "directory readable by the wrapped MCP server (repeatable)")
	fs.Var(&allowWriteDirs, "allow-write", "directory writable by the wrapped MCP server (repeatable)")
	fs.Var(&denyReadDirs, "deny-read", "extra directory blocked from reads (repeatable)")
	fs.Var(&passEnv, "pass-env", "host environment variable name to pass through after scrubbing (repeatable)")
	fs.Var(&secretSpecs, "secret", "inject secret into child env: ENV_VAR=keychain-name or ENV_VAR=env:HOST_VAR (repeatable)")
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

	// Resolve secrets from OS keychain or explicit env:HOST_VAR references.
	store := secrets.DefaultOSStore()
	injectedSecrets := make(map[string]string, len(secretSpecs))
	for _, spec := range secretSpecs {
		envName, val, err := secrets.ResolveSpec(spec, store)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[agent-cage] failed to resolve --secret %q: %v\n", spec, err)
			return 1
		}
		injectedSecrets[envName] = val
	}

	sbCfg := sandbox.Config{
		Mode:            sandbox.Mode(*sandboxMode),
		AllowDirs:       allowDirs,
		AllowWriteDirs:  allowWriteDirs,
		DenyReadDirs:    denyReadDirs,
		NoNet:           *noNet,
		AllowEnvFiles:   *allowEnvFiles,
		PassEnv:         passEnv,
		InjectedSecrets: injectedSecrets,
		WorkDir:         *workDir,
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

	logger := auditlog.New(*auditLogPath)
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
		Redactor:       secrets.NewRedactor(injectedSecrets),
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
