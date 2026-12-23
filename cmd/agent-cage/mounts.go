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
	// Open both folders before reading the mount table, because opening one can automount it.
	homeRef, err := openFolder(home)
	if err != nil {
		return false, err
	}
	dirRef, err := openFolder(dir)
	if err != nil {
		return false, err
	}
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return false, err
	}
	mounts, err := parseMountInfo(string(data))
	if err != nil {
		return false, err
	}
	homeLoc, err := locate(mounts, homeRef)
	if err != nil {
		return false, err
	}
	dirLoc, err := locate(mounts, dirRef)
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

// folderRef is a folder's resolved path, or that of its nearest existing parent.
type folderRef struct {
	resolved string
	missing  string // the part of the path that doesn't exist
	mountID  string
}

func openFolder(p string) (folderRef, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return folderRef{}, err
	}
	missing := ""
	resolved, err := filepath.EvalSymlinks(abs)
	for errors.Is(err, fs.ErrNotExist) && abs != "/" {
		if _, lerr := os.Lstat(abs); lerr == nil {
			return folderRef{}, fmt.Errorf("%s is a symlink to a missing folder", abs)
		}
		missing = filepath.Join(filepath.Base(abs), missing)
		abs = filepath.Dir(abs)
		resolved, err = filepath.EvalSymlinks(abs)
	}
	if err != nil {
		return folderRef{}, err
	}
	id, err := mountID(resolved)
	if err != nil {
		return folderRef{}, err
	}
	return folderRef{resolved: resolved, missing: missing, mountID: id}, nil
}

func locate(mounts []mount, ref folderRef) (location, error) {
	for _, m := range mounts {
		if m.id != ref.mountID {
			continue
		}
		if !contains(m.point, ref.resolved) {
			return location{}, fmt.Errorf("mount %s moved during the check", m.id)
		}
		rel, err := filepath.Rel(m.point, ref.resolved)
		if err != nil {
			return location{}, err
		}
		return location{
			path:   filepath.Join(ref.resolved, ref.missing),
			device: m.device,
			inFS:   filepath.Join(m.root, rel, ref.missing),
		}, nil
	}
	return location{}, fmt.Errorf("mount %s is not in the mount table", ref.mountID)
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
