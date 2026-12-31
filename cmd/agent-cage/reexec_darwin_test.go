//go:build darwin

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

const (
	testAsCLI      = "AGENT_CAGE_TEST_AS_CLI"
	testReadParent = "AGENT_CAGE_TEST_READ_PARENT"
	testHostVar    = "AGENT_CAGE_TEST_HOST_VAR"
	testHostValue  = "made-up-host-value-4711"
)

// TestMain lets the test binary stand in for agent-cage and for the program it wraps, so
// that the test below runs the real start-up path and the real sandbox.
func TestMain(m *testing.M) {
	env := os.Environ()
	restarted := len(env) == 1 && strings.HasPrefix(env[0], startupEnvFD+"=")
	switch {
	case restarted || os.Getenv(testAsCLI) == "1":
		main()
	case os.Getenv(testReadParent) == "1":
		printParentStartupEnv()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// printParentStartupEnv does what a hostile wrapped program can do on macOS: ask the kernel
// for the environment its parent was started with. It reports on stderr, because wrap drops
// standard output that isn't JSON.
func printParentStartupEnv() {
	report := func(a ...any) { fmt.Fprintln(os.Stderr, a...) }
	if _, ok := os.LookupEnv(testHostVar); ok {
		report("OWN_ENV_HAS_HOST_VAR")
	}
	for fd := 3; fd < 64; fd++ {
		var st syscall.Stat_t
		if syscall.Fstat(fd, &st) == nil && st.Mode&syscall.S_IFMT == syscall.S_IFSOCK {
			report("INHERITED_SOCKET", fd)
		}
	}
	entries, err := startupStrings(os.Getppid())
	if err != nil {
		report("READ_FAILED", err)
		return
	}
	report("READ_OK")
	for _, entry := range entries {
		switch {
		case strings.HasPrefix(entry, testHostVar+"="):
			report("PARENT_HOLDS", entry)
		case strings.HasPrefix(entry, startupEnvFD+"="):
			report("PARENT_RESTARTED")
		}
	}
}

// startupStrings returns the arguments and environment that pid was started with, as the
// kernel reports them (sysctl kern.procargs2).
func startupStrings(pid int) ([]string, error) {
	mib := [3]int32{1 /* CTL_KERN */, 49 /* KERN_PROCARGS2 */, int32(pid)}
	buf := make([]byte, 1<<20) // the kernel refuses a larger buffer
	size := uintptr(len(buf))
	_, _, errno := syscall.Syscall6(syscall.SYS___SYSCTL,
		uintptr(unsafe.Pointer(&mib[0])), uintptr(len(mib)),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, 0)
	if errno != 0 {
		return nil, errno
	}
	if size < 4 {
		return nil, fmt.Errorf("short answer of %d bytes", size)
	}
	var out []string
	for _, part := range bytes.Split(buf[4:size], []byte{0}) {
		if len(part) > 0 {
			out = append(out, string(part))
		}
	}
	return out, nil
}

// cageCommand runs this test binary as agent-cage, with a deadline so that a restart that
// blocks fails the test.
func cageCommand(t *testing.T, args ...string) *exec.Cmd {
	t.Helper()
	if _, err := os.Stat("/usr/bin/sandbox-exec"); err != nil {
		t.Skip("sandbox-exec is not available")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, self, args...)
	cmd.Env = append(os.Environ(), testAsCLI+"=1")
	return cmd
}

func TestWrappedProgramCannotReadStartupEnvironment(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for command, folderFlag := range map[string]string{"run": "--workspace", "wrap": "--allow-dir"} {
		t.Run(command, func(t *testing.T) {
			cmd := cageCommand(t, command, "--audit-log=", folderFlag, t.TempDir(), "--no-net",
				"--pass-env", testReadParent, "--", self)
			cmd.Env = append(cmd.Env, testReadParent+"=1", testHostVar+"="+testHostValue)
			out, err := cmd.CombinedOutput()
			got := string(out)
			if err != nil {
				t.Fatalf("agent-cage %s failed: %v\n%s", command, err, got)
			}
			if !strings.Contains(got, "READ_OK") {
				t.Fatalf("the wrapped program could not ask for its parent's start-up strings, so this test proves nothing:\n%s", got)
			}
			if !strings.Contains(got, "PARENT_RESTARTED") {
				t.Errorf("expected the parent to be the restarted agent-cage:\n%s", got)
			}
			for _, leak := range []string{"OWN_ENV_HAS_HOST_VAR", "INHERITED_SOCKET", testHostValue} {
				if strings.Contains(got, leak) {
					t.Errorf("host environment reached the wrapped program (%s):\n%s", leak, got)
				}
			}
		})
	}
}

// The restart must not change what the wrapped program gets or what the caller gets back.
func TestRestartKeepsEnvironmentArgumentsInputAndExitCode(t *testing.T) {
	const name = "AGENT_CAGE_TEST_PASSED"
	value := " has=equals\ttab\nand Ünïcode " + strings.Repeat("x", 300<<10)
	cmd := cageCommand(t, "run", "--audit-log=", "--workspace", t.TempDir(), "--pass-env", name, "--",
		"/bin/sh", "-c", `read -r line; printf '%s|' "$line" "$@"; printf '%s' "$`+name+`"; exit 7`, "sh", "a b", "", "new\nline")
	cmd.Env = append(cmd.Env, name+"="+value)
	cmd.Stdin = strings.NewReader("typed input\n")
	out, err := cmd.Output()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 7 {
		t.Fatalf("exit = %v, want code 7", err)
	}
	if want := "typed input|a b||new\nline|" + value; string(out) != want {
		t.Fatalf("got %d bytes %.80q, want %d bytes %.80q", len(out), out, len(want), want)
	}
}

func TestRestartMarkerFromOutsideIsRefused(t *testing.T) {
	socketEnd := func(t *testing.T, data string, closeWriter bool) *os.File {
		fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := syscall.Write(fds[1], []byte(data)); err != nil {
			t.Fatal(err)
		}
		writer := os.NewFile(uintptr(fds[1]), "writer")
		if closeWriter {
			_ = writer.Close()
		} else {
			t.Cleanup(func() { _ = writer.Close() })
		}
		reader := os.NewFile(uintptr(fds[0]), "reader")
		t.Cleanup(func() { _ = reader.Close() })
		return reader
	}
	file, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	for name, tc := range map[string]struct {
		fd    string
		extra *os.File
	}{
		"not open":                {"60", nil},
		"not a number":            {"x", nil},
		"not a socket":            {"3", file},
		"someone else's socket":   {"3", socketEnd(t, "HOME=/tmp", true)},
		"socket that stays open":  {"3", socketEnd(t, startupEnvHeader+"HOME=/tmp", false)},
		"socket that has no data": {"3", socketEnd(t, "", true)},
	} {
		t.Run(name, func(t *testing.T) {
			cmd := cageCommand(t, "run", "--audit-log=", "--workspace", t.TempDir(), "--", "/usr/bin/true")
			cmd.Env = []string{startupEnvFD + "=" + tc.fd}
			cmd.Stdin = strings.NewReader("HOME=/tmp")
			if tc.extra != nil {
				cmd.ExtraFiles = []*os.File{tc.extra}
			}
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 2 || !strings.Contains(string(out), "can't restore the environment") {
				t.Fatalf("expected exit 2 and a restore error, got %v: %s", err, out)
			}
		})
	}
}

// The wrapped program's input must still be there after a marker that points at it is
// refused. It is a socket here, as it is when some MCP clients start a server, so that only
// the check for standard streams protects it.
func TestRestartMarkerDoesNotUseUpStandardInput(t *testing.T) {
	const input = "client message"
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fds[0])
	if _, err := syscall.Write(fds[1], []byte(input)); err != nil {
		t.Fatal(err)
	}
	_ = syscall.Close(fds[1])
	// The command gets a duplicate, so fds[0] stays readable here afterwards.
	dup, err := syscall.Dup(fds[0])
	if err != nil {
		t.Fatal(err)
	}
	stdin := os.NewFile(uintptr(dup), "stdin")
	defer stdin.Close()

	cmd := cageCommand(t, "run", "--audit-log=", "--workspace", t.TempDir(), "--", "/usr/bin/true")
	cmd.Env = []string{startupEnvFD + "=0"}
	cmd.Stdin = stdin
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 2 || !strings.Contains(string(out), "is a standard stream") {
		t.Errorf("expected exit 2 and a standard stream error, got %v: %s", err, out)
	}
	buf := make([]byte, 64)
	n, err := syscall.Read(fds[0], buf)
	if err != nil || string(buf[:n]) != input {
		t.Errorf("input left = %q (%v), want %q", buf[:max(n, 0)], err, input)
	}
}

func TestStartupEnvRoundTrip(t *testing.T) {
	big := "BIG=" + strings.Repeat("x", 900<<10)
	for name, env := range map[string][]string{
		"empty":   nil,
		"usual":   {"HOME=/Users/someone", "PATH=/usr/bin:/bin", "EMPTY="},
		"awkward": {"A=has=equals", "B=line one\nline two", "C=tab\there", "D= spaces ", "Ünïcode=žä"},
		"large":   {"HOME=/Users/someone", big},
	} {
		t.Run(name, func(t *testing.T) {
			fd, err := stashStartupEnv(env)
			if err != nil {
				t.Fatal(err)
			}
			got, err := readStartupEnv(fmt.Sprint(fd))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Join(got, "\x00") != strings.Join(env, "\x00") {
				t.Fatalf("got %d entries back, want %d", len(got), len(env))
			}
		})
	}
	for _, bad := range []string{"", "abc", "-1", "9999"} {
		if _, err := readStartupEnv(bad); err == nil {
			t.Fatalf("readStartupEnv(%q) succeeded, want an error", bad)
		}
	}
}

func TestOnlyRunAndWrapHideTheStartupEnvironment(t *testing.T) {
	for args, want := range map[string]bool{
		"run -- claude": true, "wrap -- server": true, "audit": false, "secret list": false, "version": false, "": false,
	} {
		if got := wrapsAProgram(strings.Fields(args)); got != want {
			t.Errorf("wrapsAProgram(%q) = %v, want %v", args, got, want)
		}
	}
}
