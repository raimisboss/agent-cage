//go:build darwin

package main

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// startupEnvFD names the variable that tells a restarted agent-cage where its real
// environment is.
const startupEnvFD = "AGENT_CAGE_STARTUP_ENV_FD"

// startupEnvHeader starts the data that agent-cage hands to its restarted self.
const startupEnvHeader = "agent-cage start-up environment\x00"

// hideStartupEnv keeps the environment agent-cage was started with away from the program it
// wraps. macOS lets a program read the environment that another program of the same user
// was started with (sysctl kern.procargs2), and no Seatbelt rule blocks that. So agent-cage
// starts itself again with only startupEnvFD in its environment and hands the real one over through a
// socket pair, which never touches the disk and which only this process can read.
//
// Settings that the Go runtime reads before main, such as GOMAXPROCS, no longer affect
// agent-cage itself. The wrapped program still gets them through --pass-env.
//
// It does not return when it restarts. In the restarted process it restores the
// environment and returns nil.
func hideStartupEnv() error {
	env := os.Environ()
	if len(env) == 1 && strings.HasPrefix(env[0], startupEnvFD+"=") {
		saved, err := readStartupEnv(strings.TrimPrefix(env[0], startupEnvFD+"="))
		if err != nil {
			return fmt.Errorf("can't restore the environment after the restart: %w", err)
		}
		return restoreEnv(saved)
	}

	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("can't find agent-cage's own file to restart it without the host environment: %w", err)
	}
	fd, err := stashStartupEnv(env)
	if err != nil {
		return fmt.Errorf("can't hide the environment from the wrapped program: %w", err)
	}
	err = syscall.Exec(exe, os.Args, []string{startupEnvFD + "=" + strconv.Itoa(fd)})
	_ = syscall.Close(fd)
	return fmt.Errorf("can't restart %s without the host environment: %w", exe, err)
}

// stashStartupEnv writes env into a socket pair and returns the end to read it from, which
// stays open across the restart. The write end is closed, so the reader sees the end of the
// data. Environment entries can't contain a zero byte, so one separates them.
func stashStartupEnv(env []string) (int, error) {
	data := []byte(startupEnvHeader + strings.Join(env, "\x00"))
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return -1, err
	}
	readEnd, writeEnd := fds[0], fds[1]
	fail := func(err error) (int, error) {
		_ = syscall.Close(readEnd)
		_ = syscall.Close(writeEnd)
		return -1, err
	}
	// Nothing reads until after the restart, so the whole environment has to fit in the
	// socket's buffers. Without this a large one would block here for ever.
	room := len(data) + 64<<10
	if err := syscall.SetsockoptInt(writeEnd, syscall.SOL_SOCKET, syscall.SO_SNDBUF, room); err != nil {
		return fail(err)
	}
	if err := syscall.SetsockoptInt(readEnd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, room); err != nil {
		return fail(err)
	}
	if err := syscall.SetNonblock(writeEnd, true); err != nil {
		return fail(err)
	}
	for len(data) > 0 {
		n, err := syscall.Write(writeEnd, data)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if errors.Is(err, syscall.EAGAIN) {
			return fail(errors.New("the environment is too large"))
		}
		if err != nil {
			return fail(err)
		}
		data = data[n:]
	}
	if err := syscall.Close(writeEnd); err != nil {
		_ = syscall.Close(readEnd)
		return -1, err
	}
	return readEnd, nil
}

// readStartupEnv reads back what stashStartupEnv wrote and closes the descriptor. It refuses
// anything else, so that a marker set by the caller can't make agent-cage use up its
// standard input, wait for ever or take its environment from another source.
func readStartupEnv(fdText string) ([]string, error) {
	fd, err := strconv.Atoi(fdText)
	if err != nil || fd < 0 {
		return nil, fmt.Errorf("%s=%q is not a file descriptor", startupEnvFD, fdText)
	}
	if fd <= 2 {
		return nil, fmt.Errorf("%s=%d is a standard stream", startupEnvFD, fd)
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFSOCK {
		return nil, fmt.Errorf("%s=%d is not a socket", startupEnvFD, fd)
	}
	defer syscall.Close(fd)
	// All the data was written and the other end closed before the restart, so a read never
	// has to wait. If it would, this isn't agent-cage's own socket.
	if err := syscall.SetNonblock(fd, true); err != nil {
		return nil, err
	}
	var data []byte
	buf := make([]byte, 64<<10)
	for {
		n, err := syscall.Read(fd, buf)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if n == 0 {
			break
		}
		data = append(data, buf[:n]...)
	}
	saved, ok := strings.CutPrefix(string(data), startupEnvHeader)
	if !ok {
		return nil, fmt.Errorf("%s=%d does not hold agent-cage's environment", startupEnvFD, fd)
	}
	if saved == "" {
		return nil, nil
	}
	return strings.Split(saved, "\x00"), nil
}

// restoreEnv replaces the environment with env. As at a normal start, the first entry for
// a name wins.
func restoreEnv(env []string) error {
	os.Clearenv()
	for _, entry := range env {
		name, value, ok := strings.Cut(entry, "=")
		if !ok || name == "" || name == startupEnvFD {
			continue
		}
		if _, set := os.LookupEnv(name); set {
			continue
		}
		if err := os.Setenv(name, value); err != nil {
			return fmt.Errorf("can't restore the environment after the restart: %w", err)
		}
	}
	return nil
}
