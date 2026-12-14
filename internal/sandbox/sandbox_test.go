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
		HomeDir:            "/Users/dev",
		AllowDirs:          []string{"/Users/dev/project"},
		AllowWriteDirs:     []string{"/Users/dev/work"},
		NoNet:              true,
		AllowLocalTCPPorts: []int{54321},
		AllowEnvFiles:      false,
	})
	for _, want := range []string{
		`(deny mach-lookup`,
		`"com.apple.SecurityServer"`,
		`"com.apple.coreservices.launchservicesd"`,
		`"com.apple.appleevents"`,
		`(deny file-write*)`,
		`(deny file-read*` + "\n" + `  (subpath "/Users/dev")`,
		`(allow file-read-metadata` + "\n" + `  (subpath "/Users/dev")`,
		`"/Users/dev/project"`,
		`(deny network-outbound (remote ip))`,
		`"/var/run/mDNSResponder"`,
		`"com.apple.dnssd.service"`,
		`(remote tcp "localhost:54321")`,
		`"/Users/dev/.ssh"`,
		`"/Users/dev/.aws"`,
		`"/Users/dev/Library/Application Support/Claude"`,
		`(deny file-read* (regex #"(^|/)(\.env(\.[^/]+)?|\.dev\.vars)$"))`,
		`"/Users/dev/work"`,
	} {
		if !strings.Contains(prof, want) {
			t.Fatalf("expected Seatbelt profile to contain %q, got:\n%s", want, prof)
		}
	}
}

func TestPrepareCommandRejectsOptionAndControlInjection(t *testing.T) {
	_, _, _, err := PrepareCommand(Config{Mode: ModeOff}, "-p", []string{"(version 1)(allow default)"})
	if err == nil {
		t.Fatalf("expected PrepareCommand to reject target command starting with '-'")
	}

	_, _, _, err = PrepareCommand(Config{
		Mode:      ModeOff,
		AllowDirs: []string{"/tmp/bad\npath"},
	}, "/bin/echo", []string{"hi"})
	if err == nil {
		t.Fatalf("expected PrepareCommand to reject path containing newline")
	}

	if got := quoteSBPL("/tmp/a\"b\\c\nd"); got != `"/tmp/a\"b\\cd"` {
		t.Fatalf("unexpected quoteSBPL output: %s", got)
	}
}

func TestBuildBwrapArgsIsolatesHomeNetworkDenyDirsAndEnvFiles(t *testing.T) {
	tmp := t.TempDir()
	fakeHome := filepath.Join(tmp, "home")
	fakeSSH := filepath.Join(fakeHome, ".ssh")
	projDir := filepath.Join(fakeHome, "proj")
	denyDir := filepath.Join(projDir, "private")
	for _, d := range []string{fakeSSH, projDir, denyDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	envFile := filepath.Join(projDir, ".env")
	devVars := filepath.Join(projDir, ".dev.vars")
	if err := os.WriteFile(envFile, []byte("SECRET=1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(devVars, []byte("DEV=1"), 0o600); err != nil {
		t.Fatal(err)
	}

	args := BuildBwrapArgs(Config{
		HomeDir:       fakeHome,
		AllowDirs:     []string{fakeHome}, // intentionally broad: must STILL re-mask ~/.ssh, denyDir, .env, .dev.vars
		DenyReadDirs:  []string{denyDir},
		NoNet:         true,
		AllowEnvFiles: false,
	}, "npx", []string{"-y", "demo"})
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--unshare-net",
		"--unshare-ipc",
		"--unshare-uts",
		"--cap-drop ALL",
		"--tmpfs " + fakeHome,
		"--tmpfs " + fakeSSH,
		"--tmpfs " + denyDir,
		"--ro-bind /dev/null " + envFile,
		"--ro-bind /dev/null " + devVars,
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
	fakeDocs := filepath.Join(fakeHome, "Documents")
	projectDir := filepath.Join(fakeHome, "project")
	writeDir := filepath.Join(tmp, "writable")

	for _, d := range []string{fakeSSH, fakeDocs, projectDir, writeDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	sshKey := filepath.Join(fakeSSH, "id_rsa")
	privateDoc := filepath.Join(fakeDocs, "tax-return.txt")
	envFile := filepath.Join(projectDir, ".env")
	devVarsFile := filepath.Join(projectDir, ".dev.vars")
	publicFile := filepath.Join(projectDir, "README.md")

	if err := os.WriteFile(sshKey, []byte("PRIVATE-SSH-KEY-DATA"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(privateDoc, []byte("PRIVATE-DOCUMENTS-DATA"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(envFile, []byte("STRIPE_SECRET=sk_live_secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(devVarsFile, []byte("CF_SECRET=topsecret"), 0o600); err != nil {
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

	// 2. Reading ~/Documents/tax-return.txt outside --allow-dir must fail inside the sandbox.
	cmdDocs, _, cleanupDocs, err := PrepareCommand(cfg, "/bin/cat", []string{privateDoc})
	if err != nil {
		t.Fatalf("PrepareCommand failed: %v", err)
	}
	outDocs, errDocs := cmdDocs.CombinedOutput()
	cleanupDocs()
	if errDocs == nil || strings.Contains(string(outDocs), "PRIVATE-DOCUMENTS-DATA") {
		t.Fatalf("sandbox failed to block reading unapproved $HOME path %s (err=%v, out=%q)", privateDoc, errDocs, string(outDocs))
	}

	// 3. Reading project/.env and project/.dev.vars must fail.
	if runtime.GOOS == "darwin" {
		for _, secretFile := range []string{envFile, devVarsFile} {
			cmd2, _, cleanup2, err := PrepareCommand(cfg, "/bin/cat", []string{secretFile})
			if err != nil {
				t.Fatalf("PrepareCommand failed: %v", err)
			}
			out2, err2 := cmd2.CombinedOutput()
			cleanup2()
			if err2 == nil || strings.Contains(string(out2), "SECRET") {
				t.Fatalf("seatbelt sandbox failed to block reading %s (err=%v, out=%q)", secretFile, err2, string(out2))
			}
		}
	}

	// 4. Reading normal project/README.md inside --allow-dir must succeed.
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
