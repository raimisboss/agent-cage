package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestReachesHome(t *testing.T) {
	const table = `20 1 8:1 / / rw - ext4 /dev/sda1 rw
21 20 0:30 /@home /home rw - btrfs /dev/sdb rw
22 20 0:30 / /mnt/pool rw - btrfs /dev/sdb rw
23 20 0:30 /@home/me /srv/my\040data/me rw - btrfs /dev/sdb rw
24 20 0:30 /@home/me/project /srv/project rw - btrfs /dev/sdb rw
25 20 8:2 / /srv/other rw - ext4 /dev/sda2 rw
`
	mounts, err := parseMountInfo(table)
	if err != nil {
		t.Fatal(err)
	}
	home := location{path: "/home/me", device: "0:30", inFS: "/@home/me"}
	for _, tc := range []struct {
		name string
		dir  location
		want bool
	}{
		{"bind mount of home", location{"/srv/my data/me", "0:30", "/@home/me"}, true},
		{"parent of a bind mount", location{"/srv/my data", "8:1", "/srv/my data"}, true},
		{"grandparent of a bind mount", location{"/srv", "8:1", "/srv"}, true},
		{"whole filesystem at a second path", location{"/mnt/pool", "0:30", "/"}, true},
		{"parent of that filesystem", location{"/mnt", "8:1", "/mnt"}, true},
		{"project at a second path", location{"/srv/project", "0:30", "/@home/me/project"}, false},
		{"another user's home", location{"/mnt/pool/@home/you", "0:30", "/@home/you"}, false},
		{"name that starts like home", location{"/mnt/pool/@home/me2", "0:30", "/@home/me2"}, false},
		{"same path on another filesystem", location{"/srv/other/@home", "8:2", "/@home"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := reachesHome(mounts, home, tc.dir); got != tc.want {
				t.Fatalf("reachesHome(%+v) = %v, want %v", tc.dir, got, tc.want)
			}
		})
	}
	if _, err := parseMountInfo("20 1 8:1\n"); err == nil {
		t.Fatal("expected an error for a truncated line")
	}
}

const mountTestEnv = "AGENT_CAGE_TEST_MOUNT_ROOT"

// TestCommandsRefuseHomeAtSecondPath uses real mounts. It runs this test binary again inside
// bubblewrap, which mounts a synthetic home folder at second paths without needing root.
func TestCommandsRefuseHomeAtSecondPath(t *testing.T) {
	if root := os.Getenv(mountTestEnv); root != "" {
		checkSecondPaths(t, root)
		return
	}
	if runtime.GOOS != "linux" {
		t.Skip("needs Linux mounts")
	}
	bwrap, err := exec.LookPath("bwrap")
	if err != nil {
		t.Skip("bubblewrap not found")
	}
	root := t.TempDir()
	dir := func(parts ...string) string {
		p := filepath.Join(append([]string{root}, parts...)...)
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	dir("users", "me", "project")
	cmd := exec.Command(bwrap, "--dev-bind", "/", "/",
		"--bind", filepath.Join(root, "users", "me"), dir("direct", "my home"),
		"--bind", filepath.Join(root, "users"), dir("parent", "users"),
		"--bind", filepath.Join(root, "users", "me", "project"), dir("work", "project"),
		"--", os.Args[0], "-test.run=^TestCommandsRefuseHomeAtSecondPath$", "-test.v")
	cmd.Env = append(os.Environ(), mountTestEnv+"="+root)
	out, err := cmd.CombinedOutput()
	t.Logf("inside bubblewrap:\n%s", out)
	if err != nil {
		t.Fatal(err)
	}
}

func checkSecondPaths(t *testing.T, root string) {
	t.Setenv("HOME", filepath.Join(root, "users", "me"))
	const unset = "AGENT_CAGE_TEST_UNSET_SECRET"
	for _, c := range []struct {
		flag    string
		command func([]string) int
	}{
		{"--allow-dir", runWrap},
		{"--allow-write", runWrap},
		{"--workspace", runAgent},
	} {
		for dir, refused := range map[string]bool{
			"direct/my home":          true,
			"direct":                  true,
			"parent/users/me":         true,
			"parent/users":            true,
			"parent":                  true,
			"direct/my home/project":  false,
			"parent/users/me/project": false,
			"work":                    false,
			"work/project":            false,
		} {
			t.Run(c.flag+" "+dir, func(t *testing.T) {
				var code int
				stderr := captureStderr(t, func() {
					code = c.command([]string{"--audit-log=", "--sandbox", "off", "--secret", "X=env:" + unset, c.flag, filepath.Join(root, dir), "--", "unused"})
				})
				if refused && (code != 2 || !strings.Contains(stderr, "refusing "+c.flag+" set to $HOME")) {
					t.Fatalf("expected exit 2 and a refusal, got %d: %s", code, stderr)
				}
				if !refused && (code != 1 || !strings.Contains(stderr, unset)) {
					t.Fatalf("expected the folder to be accepted and the secret to fail, got %d: %s", code, stderr)
				}
			})
		}
	}
}
