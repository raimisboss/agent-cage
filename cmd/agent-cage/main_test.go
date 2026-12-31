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

func TestExposesHomeIgnoresLetterCase(t *testing.T) {
	parent, home, _, _, _ := homeFixture(t)
	upper := filepath.Join(parent, "HOME")
	if _, err := os.Stat(upper); err != nil {
		t.Skip("this filesystem is case-sensitive")
	}
	if !exposesHome(home, upper) {
		t.Fatalf("exposesHome(%q, %q) = false, want true", home, upper)
	}
}

// Each command gets a secret that can't be resolved, which exits with 1. Exit 2 with a
// refusal therefore shows that the check comes before secrets and the wrapped program.
func TestCommandsRefuseHomeBeforeReadingSecrets(t *testing.T) {
	parent, home, project, other, link := homeFixture(t)
	t.Setenv("HOME", home)
	const unset = "AGENT_CAGE_TEST_UNSET_SECRET"
	t.Setenv(unset, "") // restores the original value after the test
	if err := os.Unsetenv(unset); err != nil {
		t.Fatal(err)
	}
	tabFolder := filepath.Join(other, "tab\tfolder")
	if err := os.Mkdir(tabFolder, 0o755); err != nil {
		t.Fatal(err)
	}
	tabLink := filepath.Join(other, "tab-link")
	if err := os.Symlink(tabFolder, tabLink); err != nil {
		t.Fatal(err)
	}
	call := func(t *testing.T, c homeCheck, dir string) (int, string) {
		t.Helper()
		var code int
		stderr := captureStderr(t, func() {
			args := append([]string{"--audit-log=", "--sandbox", "off", "--secret", "X=env:" + unset}, c.extra...)
			code = c.command(append(args, c.flag, dir, "--", "unused"))
		})
		return code, stderr
	}
	// run mounts the current folder as its workspace unless told otherwise, and that would
	// be refused first here. An empty --workspace leaves only the flag under test.
	noWorkspace := []string{"--workspace", ""}
	commands := []homeCheck{
		{"wrap", "--allow-dir", runWrap, nil},
		{"wrap", "--allow-write", runWrap, nil},
		{"run", "--workspace", runAgent, nil},
		{"run", "--allow-dir", runAgent, noWorkspace},
		{"run", "--allow-write", runAgent, noWorkspace},
	}

	for _, c := range commands {
		for name, dir := range map[string]string{
			"home": home, "dot": ".", "parent": parent, "symlink": link, "missing then dot-dot": home + "/missing/..",
		} {
			t.Run(c.name+" "+c.flag+" "+name, func(t *testing.T) {
				t.Chdir(home)
				code, stderr := call(t, c, dir)
				if code != 2 || !strings.Contains(stderr, "refusing "+c.flag+" set to $HOME") {
					t.Fatalf("expected exit 2 and a refusal, got %d: %s", code, stderr)
				}
			})
		}
		for name, dir := range map[string]string{
			"home with a tab": home + "\t", "root with a tab": "/\t", "home with DEL": home + "\x7f", "folder with a tab": tabFolder, "link to a tab": tabLink,
		} {
			t.Run(c.name+" "+c.flag+" "+name, func(t *testing.T) {
				code, stderr := call(t, c, dir)
				if code != 2 || !strings.Contains(stderr, "contains control character") {
					t.Fatalf("expected exit 2 and a control character message, got %d: %s", code, stderr)
				}
			})
		}
		t.Run(c.name+" "+c.flag+" HOME with a tab", func(t *testing.T) {
			t.Setenv("HOME", tabFolder)
			code, stderr := call(t, c, project)
			if code != 2 || !strings.Contains(stderr, "invalid home path") {
				t.Fatalf("expected exit 2 and a home path message, got %d: %s", code, stderr)
			}
		})
		for _, dir := range []string{project, other} {
			t.Run(c.name+" "+c.flag+" allows "+filepath.Base(dir), func(t *testing.T) {
				code, stderr := call(t, c, dir)
				if code != 1 || !strings.Contains(stderr, unset) {
					t.Fatalf("expected the folder to be accepted and the secret to fail, got %d: %s", code, stderr)
				}
			})
		}
		for _, value := range []string{"", "relative/home"} {
			t.Run(c.name+" "+c.flag+" HOME="+value, func(t *testing.T) {
				t.Setenv("HOME", value)
				code, stderr := call(t, c, project)
				if code != 2 || !strings.Contains(stderr, "set HOME to the full path") {
					t.Fatalf("expected exit 2 and a HOME message, got %d: %s", code, stderr)
				}
			})
		}
	}
}

// homeCheck is one command and flag that must refuse the home folder.
type homeCheck struct {
	name    string
	flag    string
	command func([]string) int
	extra   []string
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
