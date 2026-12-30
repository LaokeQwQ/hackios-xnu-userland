// SPDX-License-Identifier: MIT
package main

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	roothideParentDefault = "/private/var/containers/Bundle/Application"
	roothideShimHostPath  = "/annibale/lib/libannibale-roothide-shim.dylib"
)

// RootHide's roothideinit.dylib constructor asserts the basename of the jailbreak
// root is ".jbroot-" followed by 16 hex digits whose low byte is the XOR of the
// upper 7 bytes and whose 64-bit value is non-zero.
func isJBRootName(name string) bool {
	if len(name) != 24 || !strings.HasPrefix(name, ".jbroot-") {
		return false
	}
	var val uint64
	for i := 8; i < 24; i++ {
		c := name[i]
		var nib uint64
		switch {
		case c >= '0' && c <= '9':
			nib = uint64(c - '0')
		case c >= 'a' && c <= 'f':
			nib = uint64(c - 'a' + 10)
		case c >= 'A' && c <= 'F':
			nib = uint64(c - 'A' + 10)
		default:
			return false
		}
		val = (val << 4) | nib
	}
	if val == 0 {
		return false
	}
	var check byte
	for shift := 8; shift < 64; shift += 8 {
		check ^= byte(val >> shift)
	}
	return check == byte(val)
}

func generateJBRootName() (string, error) {
	var b [8]byte
	for {
		if _, err := rand.Read(b[:7]); err != nil {
			return "", err
		}
		var check byte
		for i := 0; i < 7; i++ {
			check ^= b[i]
		}
		b[7] = check
		if v := binary.BigEndian.Uint64(b[:]); v != 0 {
			return fmt.Sprintf(".jbroot-%016X", v), nil
		}
	}
}

// Returns the unique managed .jbroot-<16HEX> directory name under parentPath,
// "" if none exists, or fs.ErrExist if multiple or unmanaged entries exist.
func findRootHideRoot(parentPath string) (string, error) {
	if parentPath == "" {
		return "", nil
	}
	entries, err := os.ReadDir(parentPath)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var found string
	count := 0
	for _, e := range entries {
		if isJBRootName(e.Name()) {
			count++
			if count == 1 {
				found = e.Name()
			}
		}
	}
	if count == 0 {
		return "", nil
	}
	if count > 1 {
		return "", fs.ErrExist
	}
	parent, err := os.OpenRoot(parentPath)
	if err != nil {
		return "", err
	}
	defer parent.Close()
	owned, err := managedDirectory(parent, found)
	if err != nil || !owned {
		return "", fs.ErrExist
	}
	layout, err := installedLayout(parent, found)
	if err != nil || layout != "RootHide" {
		return "", fs.ErrExist
	}
	return found, nil
}

func ensureRootHideLink(root *os.Root, rel, target string) error {
	st, err := root.Lstat(rel)
	if err == nil {
		if st.Mode()&fs.ModeSymlink == 0 {
			return fmt.Errorf("roothide link %s is not a symlink", rel)
		}
		got, err := root.Readlink(rel)
		if err != nil {
			return err
		}
		if got != target {
			return fmt.Errorf("roothide link %s points to %q, want %q", rel, got, target)
		}
		return nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return root.Symlink(target, rel)
}

func isMachOFile(root *os.Root, rel string) bool {
	f, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	var hdr [4]byte
	n, err := io.ReadFull(f, hdr[:])
	f.Close()
	if err != nil || n != 4 {
		return false
	}
	magic := binary.LittleEndian.Uint32(hdr[:])
	switch magic {
	case 0xFEEDFACF, 0xCFFAEDFE, 0xCAFEBABE, 0xBEBAFECA, 0xFEEDFACE, 0xCEFAEDFE:
		return true
	default:
		return false
	}
}

// RootHide binaries resolve @loader_path/.jbroot/... dependencies through a
// .jbroot symlink in each directory containing Mach-O images.
func ensureRootHideLinks(root *os.Root) error {
	if err := ensureRootHideLink(root, ".jbroot", "."); err != nil {
		return err
	}
	standard := []string{"bin", "sbin", "usr/bin", "usr/sbin", "usr/lib", "usr/libexec", "usr/lib/pam"}
	for _, rel := range standard {
		if err := root.MkdirAll(rel, 0755); err != nil {
			return err
		}
		depth := strings.Count(rel, "/") + 1
		target := strings.Repeat("../", depth) + ".jbroot"
		if err := ensureRootHideLink(root, rel+"/.jbroot", target); err != nil {
			return err
		}
	}
	ensureRootHideMachOLinks(root)
	return nil
}

func ensureRootHideMachOLinks(root *os.Root) {
	skipped := map[string]bool{
		"usr/share":      true,
		"usr/include":    true,
		"Library/dpkg":   true,
		"Library/Caches": true,
	}
	checked := map[string]bool{}
	for _, top := range []string{"bin", "sbin", "usr", "Library", "Applications"} {
		st, err := root.Lstat(top)
		if err != nil || !st.IsDir() {
			continue
		}
		_ = fs.WalkDir(root.FS(), top, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if skipped[p] {
					return fs.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() {
				return nil
			}
			dir := path.Dir(p)
			if dir == "." || checked[dir] {
				return nil
			}
			linkPath := dir + "/.jbroot"
			if _, e := root.Lstat(linkPath); e == nil {
				checked[dir] = true
				return nil
			}
			if !isMachOFile(root, p) {
				return nil
			}
			checked[dir] = true
			depth := strings.Count(dir, "/") + 1
			target := strings.Repeat("../", depth) + ".jbroot"
			_ = root.Symlink(target, linkPath)
			return nil
		})
	}
}

func ensureDirIfMissing(root *os.Root, rel string, mode fs.FileMode) error {
	if _, err := root.Lstat(rel); err == nil {
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := root.MkdirAll(rel, 0755); err != nil {
		return err
	}
	return root.Chmod(rel, mode)
}

func ensureSymlinkIfMissing(root *os.Root, rel, target string, replaceTarget string) error {
	st, err := root.Lstat(rel)
	if err == nil {
		if replaceTarget != "" && st.Mode()&fs.ModeSymlink != 0 {
			if cur, e := root.Readlink(rel); e == nil && cur == replaceTarget {
				if e = root.Remove(rel); e != nil {
					return e
				}
				return root.Symlink(target, rel)
			}
		}
		return nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return root.Symlink(target, rel)
}

func copyHostFileIfMissing(root *os.Root, hostPath, rel string, mode fs.FileMode) error {
	if _, err := root.Lstat(rel); err == nil {
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	data, err := os.ReadFile(hostPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || (errors.Is(err, fs.ErrPermission) && os.Geteuid() != 0) {
			return nil
		}
		return err
	}
	f, err := root.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, mode)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr != nil || cerr != nil {
		return errors.Join(werr, cerr)
	}
	return root.Chmod(rel, mode)
}

// Create non-package RootHide base bridges (/rootfs, /dev, /var/tmp, /tmp,
// /var/root, /etc/{passwd,group,master.passwd}) and, once OwnGoal tools exist,
// build Berkeley account databases and OpenSSH host keys.
func ensureRootHideBase(root *os.Root, rootPath string, run func(string, ...string) ([]byte, error)) error {
	for _, d := range []struct {
		rel  string
		mode fs.FileMode
	}{
		{"tmp", os.ModeSticky | 0777},
		{"var", 0755},
		{"var/root", 0700},
		{"etc", 0755},
	} {
		if err := ensureDirIfMissing(root, d.rel, d.mode); err != nil {
			return err
		}
	}
	if err := ensureSymlinkIfMissing(root, "var/tmp", "../tmp", ""); err != nil {
		return err
	}
	if err := ensureSymlinkIfMissing(root, "dev", "/dev", "/rootfs/dev"); err != nil {
		return err
	}
	if err := ensureSymlinkIfMissing(root, "rootfs", "/", ""); err != nil {
		return err
	}
	for _, f := range []struct {
		host, rel string
		mode      fs.FileMode
	}{
		{"/private/etc/passwd", "etc/passwd", 0644},
		{"/private/etc/group", "etc/group", 0644},
		{"/private/etc/master.passwd", "etc/master.passwd", 0600},
	} {
		if err := copyHostFileIfMissing(root, f.host, f.rel, f.mode); err != nil {
			return err
		}
	}
	if run == nil {
		return nil
	}
	if st, err := root.Lstat("usr/sbin/pwd_mkdb"); err == nil && st.Mode().IsRegular() {
		if mp, err := root.Lstat("etc/master.passwd"); err == nil && mp.Mode().IsRegular() {
			pwdSt, pwdErr := root.Lstat("etc/pwd.db")
			spwdSt, spwdErr := root.Lstat("etc/spwd.db")
			needDB := pwdErr != nil || spwdErr != nil ||
				pwdSt.ModTime().Before(mp.ModTime()) || spwdSt.ModTime().Before(mp.ModTime())
			if needDB {
				if _, err := run(filepath.Join(rootPath, "usr/sbin/pwd_mkdb"), "-p", "/etc/master.passwd"); err != nil {
					return err
				}
				_ = root.Chmod("etc/pwd.db", 0644)
				_ = root.Chmod("etc/spwd.db", 0600)
			}
		}
	}
	if st, err := root.Lstat("usr/bin/ssh-keygen"); err == nil && st.Mode().IsRegular() {
		if sshDir, err := root.Lstat("etc/ssh"); err == nil && sshDir.IsDir() {
			needKeys := false
			for _, k := range []string{"etc/ssh/ssh_host_rsa_key", "etc/ssh/ssh_host_ecdsa_key", "etc/ssh/ssh_host_ed25519_key"} {
				if _, err := root.Lstat(k); errors.Is(err, fs.ErrNotExist) {
					needKeys = true
					break
				}
			}
			if needKeys {
				if _, err := run(filepath.Join(rootPath, "usr/bin/ssh-keygen"), "-A"); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func ensureRootHideShim(root *os.Root, shimPath string) error {
	if shimPath == "" {
		return nil
	}
	if err := root.MkdirAll("usr/lib", 0755); err != nil {
		return err
	}
	return copyHostFileIfMissing(root, shimPath, "usr/lib/libroothide.dylib", 0755)
}

// Irisin checks <irisin.app>/.jbroot/usr/lib/libroothide.dylib (jbroot("/"))
// when its bundle is installed via TrollStore outside .jbroot-<16HEX>.
func linkIrisinAppJBRoot(appPath, jbRootPath string) error {
	if appPath == "" || jbRootPath == "" {
		return nil
	}
	linkPath := filepath.Join(appPath, ".jbroot")
	st, err := os.Lstat(linkPath)
	if err == nil {
		if st.Mode()&fs.ModeSymlink == 0 {
			return fmt.Errorf("irisin .jbroot is not a symlink")
		}
		if cur, e := os.Readlink(linkPath); e == nil && cur == jbRootPath {
			return nil
		}
		if err := os.Remove(linkPath); err != nil {
			return err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return os.Symlink(jbRootPath, linkPath)
}

func repairRootHide(root *os.Root, rootPath string, run func(string, ...string) ([]byte, error)) error {
	if err := ensureRootHideLinks(root); err != nil {
		return err
	}
	if err := ensureRootHideShim(root, roothideShimHostPath); err != nil {
		return err
	}
	return ensureRootHideBase(root, rootPath, run)
}

// Unregister any bundled apps registered directly inside <rootPath>/Applications/
// (e.g. OwnGoal apps installed by irisin-install) so WIPE_JB leaves no ghost icons.
func unregisterRootApps(rootPath string, run func(string, ...string) ([]byte, error)) error {
	if rootPath == "" || run == nil {
		return nil
	}
	list, err := run(appInstaller, "list")
	if err != nil {
		return err
	}
	cleanRoot := filepath.Clean(rootPath)
	prefixes := []string{cleanRoot + "/Applications/"}
	if strings.HasPrefix(cleanRoot, "/private/var/") {
		prefixes = append(prefixes, "/var/"+strings.TrimPrefix(cleanRoot, "/private/var/")+"/Applications/")
	} else if strings.HasPrefix(cleanRoot, "/var/") {
		prefixes = append(prefixes, "/private"+cleanRoot+"/Applications/")
	}
	for _, line := range strings.Split(string(list), "\n") {
		id, p, ok := strings.Cut(line, "\t")
		if !ok || id == "" || !filepath.IsAbs(p) {
			continue
		}
		cleanP := filepath.Clean(p)
		matched := false
		for _, pref := range prefixes {
			if strings.HasPrefix(cleanP, pref) {
				matched = true
				break
			}
		}
		if matched {
			if _, err := run(appInstaller, "remove", id); err != nil {
				return err
			}
		}
	}
	return nil
}
