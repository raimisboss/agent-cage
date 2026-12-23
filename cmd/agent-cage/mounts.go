package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// mount is one line of /proc/self/mountinfo.
type mount struct {
	id     string
	device string // major:minor of the filesystem
	root   string // folder within the filesystem that is mounted
	point  string // where it is mounted
}

// location is a folder's place in the mount table: its resolved path, the filesystem it is
// on and its path within that filesystem. Two paths to one folder share device and inFS.
type location struct {
	path   string
	device string
	inFS   string
}

// mountExposesHome reports whether dir gives access to the home directory through another
// mount, such as a bind mount of the home directory below dir. Only Linux needs this.
func mountExposesHome(home, dir string) (bool, error) {
	if runtime.GOOS != "linux" {
		return false, nil
	}
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return false, err
	}
	mounts, err := parseMountInfo(string(data))
	if err != nil {
		return false, err
	}
	homeLoc, err := locate(mounts, home)
	if err != nil {
		return false, err
	}
	dirLoc, err := locate(mounts, dir)
	if err != nil {
		return false, err
	}
	return reachesHome(mounts, homeLoc, dirLoc), nil
}

// reachesHome reports whether home is within dir on the same filesystem, or within a mount
// below dir. The sandbox binds folders together with the mounts below them.
func reachesHome(mounts []mount, home, dir location) bool {
	if dir.device == home.device && contains(dir.inFS, home.inFS) {
		return true
	}
	for _, m := range mounts {
		if m.device != home.device || !contains(m.root, home.inFS) {
			continue
		}
		rel, err := filepath.Rel(m.root, home.inFS)
		if err != nil {
			return true
		}
		if contains(dir.path, filepath.Join(m.point, rel)) {
			return true
		}
	}
	return false
}

// contains reports whether path is dir or is below it. Both must be clean and absolute.
func contains(dir, path string) bool {
	return dir == "/" || path == dir || strings.HasPrefix(path, dir+"/")
}

// locate finds p in the mount table. If p doesn't exist, it uses the nearest existing parent.
func locate(mounts []mount, p string) (location, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return location{}, err
	}
	missing := ""
	resolved, err := filepath.EvalSymlinks(abs)
	for errors.Is(err, fs.ErrNotExist) && abs != "/" {
		missing = filepath.Join(filepath.Base(abs), missing)
		abs = filepath.Dir(abs)
		resolved, err = filepath.EvalSymlinks(abs)
	}
	if err != nil {
		return location{}, err
	}
	id, err := mountID(resolved)
	if err != nil {
		return location{}, err
	}
	for _, m := range mounts {
		if m.id != id {
			continue
		}
		rel, err := filepath.Rel(m.point, resolved)
		if err != nil {
			return location{}, err
		}
		return location{
			path:   filepath.Join(resolved, missing),
			device: m.device,
			inFS:   filepath.Join(m.root, rel, missing),
		}, nil
	}
	return location{}, fmt.Errorf("mount %s is not in the mount table", id)
}

// mountID asks the kernel which mount p is on. Matching p against the mount points instead
// would go wrong when one mount hides another.
func mountID(p string) (string, error) {
	const oPath = 0x200000 // O_PATH, which needs no read permission; package syscall lacks it
	f, err := os.OpenFile(p, oPath, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", f.Fd()))
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(info), "\n") {
		if id, ok := strings.CutPrefix(line, "mnt_id:"); ok {
			return strings.TrimSpace(id), nil
		}
	}
	return "", errors.New("the kernel did not report a mount ID")
}

func parseMountInfo(data string) ([]mount, error) {
	var mounts []mount
	for _, line := range strings.Split(data, "\n") {
		if line == "" {
			continue
		}
		f := strings.Split(line, " ")
		if len(f) < 5 {
			return nil, errors.New("unexpected line in the mount table")
		}
		mounts = append(mounts, mount{id: f[0], device: f[2], root: unescapeMount(f[3]), point: unescapeMount(f[4])})
	}
	return mounts, nil
}

// unescapeMount decodes the octal escapes the kernel writes for spaces, tabs, newlines and
// backslashes, such as \040.
func unescapeMount(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
