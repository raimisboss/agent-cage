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

func TestExposesHome(t *testing.T) {
	parent, home, project, other, link := homeFixture(t)
	for _, tc := range []struct {
		name, cwd, home, dir string
		want                 bool
	}{
		{"home", other, home, home, true},
		{"trailing slash", other, home, home + "/", true},
		{"dot in home", home, home, ".", true},
		{"parent of home", other, home, parent, true},
		{"root", other, home, "/", true},
		{"dot-dot from a project", project, home, "..", true},
		{"missing folder then dot-dot", other, home, home + "/missing/..", true},
		{"symlink to home", other, home, link, true},
		{"HOME is a symlink", other, link, home, true},
		{"HOME doesn't exist", other, home + "/new", home + "/new", true},
		{"parent of a HOME that doesn't exist", other, home + "/new", home, true},
		{"project in home", home, home, "project", false},
		{"dot in a project", project, home, ".", false},
		{"folder outside home", home, home, other, false},
		// The sandbox cleans this to "other" too, so it never reaches the symlink's target.
		{"symlink then dot-dot", home, home, link + "/..", false},
		{"name that starts like home", other, home, home + "-other", false},
		{"missing folder in home", home, home, "missing", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Chdir(tc.cwd)
			if got := exposesHome(tc.home, tc.dir); got != tc.want {
				t.Fatalf("exposesHome(%q, %q) in %s = %v, want %v", tc.home, tc.dir, tc.cwd, got, tc.want)
			}
		})
	}
}

// Each command gets a secret that can't be resolved, which exits with 1. Exit 2 with a
// refusal therefore shows that the check comes before secrets and the wrapped program.
func TestCommandsRefuseHomeBeforeReadingSecrets(t *testing.T) {
	parent, home, project, other, link := homeFixture(t)
	t.Setenv("HOME", home)
	const unset = "AGENT_CAGE_TEST_UNSET_SECRET"
	call := func(t *testing.T, command func([]string) int, flagName, dir string) (int, string) {
		t.Helper()
		var code int
		stderr := captureStderr(t, func() {
			code = command([]string{"--audit-log=", "--sandbox", "off", "--secret", "X=env:" + unset, flagName, dir, "--", "unused"})
		})
		return code, stderr
	}
	commands := []struct {
		flag    string
		command func([]string) int
	}{
		{"--allow-dir", runWrap},
		{"--allow-write", runWrap},
		{"--workspace", runAgent},
	}

	for _, c := range commands {
		for name, dir := range map[string]string{
			"home": home, "dot": ".", "parent": parent, "symlink": link, "missing then dot-dot": home + "/missing/..",
		} {
			t.Run(c.flag+" "+name, func(t *testing.T) {
				t.Chdir(home)
				code, stderr := call(t, c.command, c.flag, dir)
				if code != 2 || !strings.Contains(stderr, "refusing "+c.flag+" set to $HOME") {
					t.Fatalf("expected exit 2 and a refusal, got %d: %s", code, stderr)
				}
			})
		}
		for _, dir := range []string{project, other} {
			t.Run(c.flag+" allows "+filepath.Base(dir), func(t *testing.T) {
				code, stderr := call(t, c.command, c.flag, dir)
				if code != 1 || !strings.Contains(stderr, unset) {
					t.Fatalf("expected the folder to be accepted and the secret to fail, got %d: %s", code, stderr)
				}
			})
		}
		for _, value := range []string{"", "relative/home"} {
			t.Run(c.flag+" HOME="+value, func(t *testing.T) {
				t.Setenv("HOME", value)
				code, stderr := call(t, c.command, c.flag, project)
				if code != 2 || !strings.Contains(stderr, "set HOME to the full path") {
					t.Fatalf("expected exit 2 and a HOME message, got %d: %s", code, stderr)
				}
			})
		}
	}
}

func homeFixture(t *testing.T) (parent, home, project, other, link string) {
	t.Helper()
	parent = t.TempDir()
	home = filepath.Join(parent, "home")
	project = filepath.Join(home, "project")
	other = filepath.Join(parent, "other")
	link = filepath.Join(other, "home-link")
	for _, dir := range []string{project, other} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(home, link); err != nil {
		t.Fatal(err)
	}
	return parent, home, project, other, link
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
