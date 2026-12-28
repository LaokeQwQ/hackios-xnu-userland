// SPDX-License-Identifier: MIT
package main

import (
	"archive/zip"
	"embed"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"syscall"
)

// ElleKit uses the Procursus dhinakg-keyring key. The other public keys
// come from the pinned 1900 bootstrap. Each source names its own key.
//
//go:embed ellekit.gpg havoc.gpg chariz.gpg memo.gpg
var repositoryKeys embed.FS

const (
	appDir     = "Applications/Sileo.app"
	statusFile = "Library/dpkg/status"
	infoDir    = "Library/dpkg/info/"
)

func systemVersion(r io.Reader) (string, error) {
	d := xml.NewDecoder(io.LimitReader(r, 64<<10))
	for {
		token, err := d.Token()
		if err != nil {
			return "", err
		}
		tag, ok := token.(xml.StartElement)
		if !ok || tag.Name.Local != "key" {
			continue
		}
		var key string
		if err = d.DecodeElement(&key, &tag); err != nil {
			return "", err
		}
		if key != "ProductVersion" {
			continue
		}
		var v string
		if err = d.Decode(&v); err != nil {
			return "", err
		}
		if v == "" || strings.Trim(v, "0123456789.") != "" || v[0] == '.' || strings.HasSuffix(v, ".") || strings.Contains(v, "..") {
			return "", errors.New("invalid system version")
		}
		return v, nil
	}
}

// This runs only in the private staging tree before publication.
func writeNew(root *os.Root, name, content string) error {
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0644)
	if err != nil {
		return err
	}
	_, err = io.WriteString(f, content)
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

// The upstream bootstrap includes three tools that require an iPhone kernel
// access provider. Keep the package index consistent with the actual platform.
func omitUnsupported(root *os.Root, pkg string) error {
	files, err := root.ReadFile(infoDir + pkg + ".list")
	if err != nil {
		return err
	}
	for _, item := range strings.Split(string(files), "\n") {
		name, ok := strings.CutPrefix(item, "/var/jb/")
		if !ok {
			continue
		}
		st, e := root.Lstat(name)
		if e != nil {
			return e
		}
		if !st.IsDir() {
			if e = root.Remove(name); e != nil {
				return e
			}
		}
	}
	entries, err := fs.ReadDir(root.FS(), infoDir[:len(infoDir)-1])
	if err != nil {
		return err
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), pkg+".") {
			if err = root.Remove(infoDir + e.Name()); err != nil {
				return err
			}
		}
	}
	return nil
}

func installMetadata(root *os.Root, version, control string, paths []string) error {
	raw, err := root.ReadFile(statusFile)
	if err != nil {
		return err
	}
	if len(raw) == 0 || len(raw) > 4<<20 {
		return errors.New("empty or oversized status file")
	}
	seen := make(map[string]bool)
	var records []string
	for _, s := range strings.Split(strings.TrimSpace(string(raw)), "\nPackage: ") {
		s = strings.TrimSpace(strings.TrimPrefix(s, "Package: "))
		pkg, _, ok := strings.Cut(s, "\n")
		if !ok || seen[pkg] || pkg == "org.coolstar.sileo" {
			return errors.New("invalid package status")
		}
		seen[pkg] = true
		switch pkg {
		case "shshd", "libdimentio0", "libkrw0":
			if err = omitUnsupported(root, pkg); err != nil {
				return err
			}
			continue
		}
		records = append(records, "Package: "+s)
	}
	for _, required := range []string{"apt", "dpkg", "coreutils", "libzstd1", "ca-certificates"} {
		if !seen[required] {
			return fmt.Errorf("bootstrap is missing %s", required)
		}
	}
	for _, p := range [][2]string{{"firmware", version}, {"cy+os.ios", version}, {"cy+cpu.arm64", "0"}, {"org.swift.libswift", "5.0"}} {
		if !seen[p[0]] {
			records = append(records, fmt.Sprintf("Package: %s\nStatus: install ok installed\nPriority: required\nSection: System\nMaintainer: HackiOS\nArchitecture: iphoneos-arm64\nVersion: %s\nDescription: Runtime provided by iOS", p[0], p[1]))
		}
	}
	records = append(records, control+"\nStatus: install ok installed")
	if err = writeNew(root, statusFile+".new", strings.Join(records, "\n\n")+"\n\n"); err != nil {
		return err
	}
	if err = root.Rename(statusFile+".new", statusFile); err != nil {
		return err
	}
	if err = writeNew(root, infoDir+"org.coolstar.sileo.list", "/.\n/var\n/var/jb\n"+strings.Join(paths, "\n")+"\n"); err != nil {
		return err
	}
	for _, dir := range []string{"Library/dpkg/updates", "Library/dpkg/triggers", "Library/LaunchDaemons", "Library/MobileSubstrate", "usr/lib/TweakInject", "var/lib/apt/lists/partial", "var/cache/apt/archives/partial", "var/log/apt", "etc/apt/sources.list.d"} {
		if err = root.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	if _, err = root.Lstat("Library/MobileSubstrate/DynamicLibraries"); errors.Is(err, fs.ErrNotExist) {
		if err = root.Symlink("../../usr/lib/TweakInject", "Library/MobileSubstrate/DynamicLibraries"); err != nil {
			return err
		}
	}
	if err = installRootlessSources(root); err != nil {
		return err
	}
	for _, dir := range []string{"var/mobile", "var/mobile/Library", "var/mobile/Library/Preferences", "var/mobile/Library/Caches", "var/mobile/Documents", "var/lib/apt/sileolists", "var/lib/apt/sileolists/partial"} {
		if err = root.MkdirAll(dir, 0755); err != nil {
			return err
		}
		st, e := root.Lstat(dir)
		if e != nil || !st.IsDir() {
			return fmt.Errorf("unexpected mobile path %s", dir)
		}
		if os.Geteuid() == 0 {
			if err = root.Chown(dir, 501, 501); err != nil {
				return err
			}
		}
	}
	if err = root.Chmod("tmp", os.ModeSticky|0777); err != nil {
		return err
	}
	if err = writeNew(root, "etc/apt/apt.conf.d/99annibale-ca", "Acquire::https::CaInfo \"/var/jb/etc/ssl/certs/cacert.pem\";\n"); err != nil {
		return err
	}
	for _, name := range []string{"usr/bin/apt", "usr/bin/dpkg", "usr/sbin/pwd_mkdb", "etc/master.passwd", "etc/ssl/certs/cacert.pem", appDir + "/Info.plist", appDir + "/Sileo"} {
		if st, e := root.Lstat(name); e != nil || !st.Mode().IsRegular() || st.Size() == 0 {
			return fmt.Errorf("missing required file %s", name)
		}
	}
	return nil
}

// Build only from a newly verified, unmodified app archive. No package
// maintenance scripts or caller-provided paths are passed to the app installer.
func writeIPA(root *os.Root, out io.Writer, bundleDir string) error {
	zw := zip.NewWriter(out)
	err := fs.WalkDir(root.FS(), bundleDir, func(n string, de fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if de.IsDir() {
			return nil
		}
		st, err := de.Info()
		if err != nil {
			return err
		}
		if !st.Mode().IsRegular() {
			return fmt.Errorf("unsupported app entry %s", n)
		}
		h, err := zip.FileInfoHeader(st)
		if err != nil {
			return err
		}
		h.Name = "Payload/" + strings.TrimPrefix(n, "Applications/")
		h.Method = zip.Store
		w, err := zw.CreateHeader(h)
		if err != nil {
			return err
		}
		f, err := root.Open(n)
		if err != nil {
			return err
		}
		_, err = io.CopyN(w, f, st.Size())
		return errors.Join(err, f.Close())
	})
	return errors.Join(err, zw.Close())
}

const procursusSuite = "1900"

func installRootlessSources(root *os.Root) error {
	const lists = "etc/apt/sources.list.d/"
	if err := root.MkdirAll("etc/apt/keyrings", 0755); err != nil {
		return err
	}
	for _, repo := range []struct{ name, host, key, suite, components string }{
		{"procursus", "apt.procurs.us", "memo", procursusSuite, " main"},
		{"ellekit", "ellekit.space", "ellekit", "./", ""},
		{"havoc", "havoc.app", "havoc", "./", ""},
		{"chariz", "repo.chariz.com", "chariz", "./", ""},
	} {
		file := lists + repo.name + ".sources"
		if _, err := root.Lstat(file); err == nil {
			continue
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		key, err := repositoryKeys.ReadFile(repo.key + ".gpg")
		if err != nil {
			return err
		}
		path := "etc/apt/keyrings/" + repo.key + ".gpg"
		if err = writeNew(root, path, string(key)); err != nil {
			return err
		}
		body := fmt.Sprintf("Types: deb\nURIs: https://%s/\nSuites: %s\nComponents:%s\nSigned-By: /var/jb/%s\n", repo.host, repo.suite, repo.components, path)
		if err = writeNew(root, file, body); err != nil {
			return err
		}
	}
	return nil
}
