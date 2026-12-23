package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUsageExampleDoesNotNeedNpx(t *testing.T) {
	var buf bytes.Buffer
	printUsage(&buf)
	usage := buf.String()
	if !strings.Contains(usage, "-- your-mcp-server\n") {
		t.Fatalf("expected the wrap example to use your-mcp-server, got:\n%s", usage)
	}
	if strings.Contains(usage, "npx") {
		t.Fatalf("usage must not suggest npx, which the macOS sandbox blocks:\n%s", usage)
	}
}

func TestHomeFolderIsRefused(t *testing.T) {
	parent := t.TempDir()
	home := filepath.Join(parent, "home")
	project := filepath.Join(home, "project")
	other := filepath.Join(parent, "other")
	for _, dir := range []string{project, other} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(other, "home-link")
	if err := os.Symlink(home, link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)

	for _, tc := range []struct {
		name, cwd, dir string
		refused        bool
	}{
		{"home", other, home, true},
		{"dot in home", home, ".", true},
		{"parent of home", other, parent, true},
		{"root", other, "/", true},
		{"dot-dot from a project", project, "..", true},
		{"symlink to home", other, link, true},
		{"project in home", home, "project", false},
		{"dot in a project", project, ".", false},
		{"folder outside home", home, other, false},
		{"missing folder", home, filepath.Join(home, "missing"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Chdir(tc.cwd)
			if got := exposesHome(tc.dir); got != tc.refused {
				t.Fatalf("exposesHome(%q) in %s = %v, want %v", tc.dir, tc.cwd, got, tc.refused)
			}
		})
	}

	// The commands must stop before they start the wrapped program.
	t.Chdir(home)
	marker := filepath.Join(other, "started")
	for _, tc := range []struct {
		flag string
		run  func([]string) int
	}{
		{"--allow-dir", runWrap},
		{"--allow-write", runWrap},
		{"--workspace", runAgent},
	} {
		t.Run(tc.flag, func(t *testing.T) {
			var code int
			stderr := captureStderr(t, func() {
				code = tc.run([]string{"--audit-log=", "--sandbox", "off", tc.flag, ".", "--", "/usr/bin/touch", marker})
			})
			if code != 2 || !strings.Contains(stderr, "refusing "+tc.flag+" set to $HOME") {
				t.Fatalf("expected exit 2 and a refusal, got %d: %s", code, stderr)
			}
			if _, err := os.Stat(marker); err == nil {
				t.Fatal("the wrapped program was started")
			}
		})
	}
}

func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	defer func() { os.Stderr = old }()
	fn()
	_ = w.Close()
	out, _ := io.ReadAll(r)
	return string(out)
}
