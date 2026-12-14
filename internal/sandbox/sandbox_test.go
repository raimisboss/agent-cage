package sandbox

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestScrubEnvStripsUnapprovedHostSecrets(t *testing.T) {
	hostEnv := []string{
		"PATH=/usr/bin:/bin",
		"HOME=/Users/dev",
		"AWS_SECRET_ACCESS_KEY=leaked-aws-secret",
		"OPENAI_API_KEY=sk-proj-leaked",
		"CUSTOM_ALLOWED=yes",
	}
	scrubbed := ScrubEnv(hostEnv, []string{"CUSTOM_ALLOWED"}, map[string]string{
		"GITHUB_TOKEN": "injected-pat",
	})
	joined := strings.Join(scrubbed, "\n")

	if strings.Contains(joined, "AWS_SECRET_ACCESS_KEY") {
		t.Fatalf("AWS_SECRET_ACCESS_KEY should have been stripped: %s", joined)
	}
	if strings.Contains(joined, "OPENAI_API_KEY") {
		t.Fatalf("OPENAI_API_KEY should have been stripped: %s", joined)
	}
	if !strings.Contains(joined, "PATH=/usr/bin:/bin") {
		t.Fatalf("PATH should be preserved: %s", joined)
	}
	if !strings.Contains(joined, "CUSTOM_ALLOWED=yes") {
		t.Fatalf("CUSTOM_ALLOWED should be preserved via passEnv: %s", joined)
	}
	if !strings.Contains(joined, "GITHUB_TOKEN=injected-pat") {
		t.Fatalf("GITHUB_TOKEN should be injected: %s", joined)
	}
}

func TestBuildSeatbeltProfileIncludesCredentialAndNetDenies(t *testing.T) {
	prof := BuildSeatbeltProfile(Config{
		HomeDir:        "/Users/dev",
		AllowWriteDirs: []string{"/Users/dev/work"},
		NoNet:          true,
		AllowEnvFiles:  false,
	})
	for _, want := range []string{
		`(deny file-write*)`,
		`(deny network-outbound (remote ip))`,
		`"/Users/dev/.ssh"`,
		`"/Users/dev/.aws"`,
		`(deny file-read* (regex #"(^|/)\.env(\.[^/]+)?$"))`,
		`"/Users/dev/work"`,
	} {
		if !strings.Contains(prof, want) {
			t.Fatalf("expected Seatbelt profile to contain %q, got:\n%s", want, prof)
		}
	}
}

func TestBuildBwrapArgsIsolatesHomeAndNetwork(t *testing.T) {
	args := BuildBwrapArgs(Config{
		HomeDir:   "/home/dev",
		AllowDirs: []string{"/tmp/proj"},
		NoNet:     true,
	}, "npx", []string{"-y", "demo"})
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--unshare-net",
		"--tmpfs /home/dev",
		"--ro-bind /tmp/proj /tmp/proj",
		"-- npx -y demo",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected bwrap args to contain %q, got: %s", want, joined)
		}
	}
}

func TestLiveOSSandboxBlocksSensitiveFilesAndEnv(t *testing.T) {
	mode, desc := DetectCapability()
	if mode == ModeOff {
		t.Skipf("no native sandbox available: %s", desc)
	}

	tmp := t.TempDir()
	fakeHome := filepath.Join(tmp, "home")
	fakeSSH := filepath.Join(fakeHome, ".ssh")
	projectDir := filepath.Join(tmp, "project")
	writeDir := filepath.Join(tmp, "writable")

	for _, d := range []string{fakeSSH, projectDir, writeDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	sshKey := filepath.Join(fakeSSH, "id_rsa")
	envFile := filepath.Join(projectDir, ".env")
	publicFile := filepath.Join(projectDir, "README.md")

	if err := os.WriteFile(sshKey, []byte("PRIVATE-SSH-KEY-DATA"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(envFile, []byte("STRIPE_SECRET=sk_live_secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(publicFile, []byte("hello world"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := Config{
		Mode:           mode,
		HomeDir:        fakeHome,
		AllowDirs:      []string{projectDir},
		AllowWriteDirs: []string{writeDir},
		NoNet:          true,
		AllowEnvFiles:  false,
	}

	// 1. Reading ~/.ssh/id_rsa must fail inside the sandbox.
	cmd1, _, cleanup1, err := PrepareCommand(cfg, "/bin/cat", []string{sshKey})
	if err != nil {
		t.Fatalf("PrepareCommand failed: %v", err)
	}
	out1, err1 := cmd1.CombinedOutput()
	cleanup1()
	if err1 == nil || strings.Contains(string(out1), "PRIVATE-SSH-KEY-DATA") {
		t.Fatalf("sandbox failed to block reading %s (err=%v, out=%q)", sshKey, err1, string(out1))
	}

	// 2. Reading project/.env must fail on macOS Seatbelt (regex deny).
	if runtime.GOOS == "darwin" {
		cmd2, _, cleanup2, err := PrepareCommand(cfg, "/bin/cat", []string{envFile})
		if err != nil {
			t.Fatalf("PrepareCommand failed: %v", err)
		}
		out2, err2 := cmd2.CombinedOutput()
		cleanup2()
		if err2 == nil || strings.Contains(string(out2), "STRIPE_SECRET") {
			t.Fatalf("seatbelt sandbox failed to block reading %s (err=%v, out=%q)", envFile, err2, string(out2))
		}
	}

	// 3. Reading normal project/README.md must succeed.
	cmd3, _, cleanup3, err := PrepareCommand(cfg, "/bin/cat", []string{publicFile})
	if err != nil {
		t.Fatalf("PrepareCommand failed: %v", err)
	}
	out3, err3 := cmd3.CombinedOutput()
	cleanup3()
	if err3 != nil || strings.TrimSpace(string(out3)) != "hello world" {
		t.Fatalf("sandbox unexpectedly blocked reading %s (err=%v, out=%q)", publicFile, err3, string(out3))
	}
}
