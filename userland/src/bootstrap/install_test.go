// SPDX-License-Identifier: MIT
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func fixtureRoot(t *testing.T) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return root
}

func TestPaths(t *testing.T) {
	hdr := func(n string) *tar.Header {
		return &tar.Header{Name: "./var/jb/" + n, Typeflag: tar.TypeReg, Mode: 0755}
	}
	link := func(n, to string) *tar.Header {
		return &tar.Header{Name: "./var/jb/" + n, Typeflag: tar.TypeSymlink, Linkname: to}
	}
	for name, headers := range map[string][]*tar.Header{
		"escape": {hdr("../bad")}, "absolute": {{Name: "/var/jb/f", Typeflag: tar.TypeReg}},
		"outside": {link("outside", "/etc/hosts")}, "up": {link("up", "../../foo")},
		"symlinkParent": {link("ptr", "dir"), hdr("ptr/data")},
		"duplicate":     {hdr("foo"), hdr("foo")}, "device": {{Name: "var/jb/dev", Typeflag: tar.TypeChar}},
		"hardLink": {{Name: "var/jb/file", Typeflag: tar.TypeLink, Linkname: "/file"}},
	} {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			tw := tar.NewWriter(&buf)
			for _, h := range headers {
				if err := tw.WriteHeader(h); err != nil {
					t.Fatal(err)
				}
			}
			if err := tw.Close(); err != nil {
				t.Fatal(err)
			}
			tree := archiveTree{root: fixtureRoot(t), dirs: map[string]bool{}}
			if _, err := tree.extract(&buf, false); err == nil {
				t.Fatal("unsafe archive accepted")
			}
		})
	}
	if got, err := linkTarget("var/lib/dpkg", "/var/jb/Library/dpkg"); err != nil || got != "../../Library/dpkg" {
		t.Fatalf("prefix link: %q %v", got, err)
	}
}

func TestInterruptedAndExisting(t *testing.T) {
	root := fixtureRoot(t)
	cfg := installation{base: root.Name(), prefix: filepath.Join(t.TempDir(), "jb"), inbox: root.Name(), inboxUID: uint32(os.Geteuid())}
	if err := root.Mkdir(stageDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(cfg.staging(), cfg.prefix); err != nil {
		t.Fatal(err)
	}
	if err := writeNew(root, ipaName, "unrelated"); err != nil {
		t.Fatal(err)
	}
	if err := writeNew(root, stageDir+"/preferences", "kept"); err != nil {
		t.Fatal(err)
	}
	if err := cfg.install(root, "26.6.2"); !errors.Is(err, fs.ErrExist) {
		t.Fatal("unowned stage accepted", err)
	}
	if b, e := root.ReadFile(stageDir + "/preferences"); e != nil || string(b) != "kept" {
		t.Fatal("unowned stage changed")
	}
	if target, e := os.Readlink(cfg.prefix); e != nil || target != cfg.staging() {
		t.Fatal("unowned staging link changed")
	}
	if err := writeNew(root, stageDir+"/"+marker, "1\n"); err != nil {
		t.Fatal(err)
	}
	if err := cfg.install(root, "26.6.2"); err == nil {
		t.Fatal("missing input accepted")
	}
	if b, e := root.ReadFile(ipaName); e != nil || string(b) != "unrelated" {
		t.Fatal("unrelated package removed")
	}
	if _, err := root.Stat(stageDir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("stage survived")
	}
	if _, err := os.Lstat(cfg.prefix); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("staging link survived")
	}
	if err := os.Symlink("elsewhere", cfg.prefix); err != nil {
		t.Fatal(err)
	}
	if err := cfg.install(root, "26.6.2"); !errors.Is(err, fs.ErrExist) {
		t.Fatal(err)
	}
	if got, err := os.Readlink(cfg.prefix); err != nil || got != "elsewhere" {
		t.Fatal("foreign prefix changed")
	}
	if err := os.Remove(cfg.prefix); err != nil {
		t.Fatal(err)
	}
	if err := root.Mkdir(storeDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := writeNew(root, storeDir+"/preferences", "kept"); err != nil {
		t.Fatal(err)
	}
	if err := cfg.install(root, "26.6.2"); !errors.Is(err, fs.ErrExist) {
		t.Fatal(err)
	}
	if b, err := root.ReadFile(storeDir + "/preferences"); err != nil || string(b) != "kept" {
		t.Fatal("overwrote existing install")
	}
}

func TestRealDistribution(t *testing.T) {
	inputs := os.Getenv("ANNIBALE_BOOTSTRAP_INPUTS")
	if runtime.GOOS == "ios" {
		// A stand-alone test binary and its fixtures live in one private test directory.
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		inputs = filepath.Dir(exe)
	}
	if inputs == "" {
		t.Skip("set ANNIBALE_BOOTSTRAP_INPUTS for upstream archive verification")
	}
	firmware, err := systemVersion(strings.NewReader("<plist><dict><key>ProductVersion</key><string>26.6.2</string></dict></plist>"))
	if err != nil || firmware != "26.6.2" {
		t.Fatal(firmware, err)
	}
	root := fixtureRoot(t)
	// Reproduce mobile's staging layout without modifying the supplied files.
	inbox := t.TempDir()
	if err := os.Chmod(inbox, 0700); err != nil {
		t.Fatal(err)
	}
	var items []source
	if err := json.Unmarshal(manifest, &items); err != nil || len(items) != 2 {
		t.Fatal("invalid package manifest")
	}
	for _, item := range items {
		src, err := os.Open(filepath.Join(inputs, item.Name))
		if err != nil {
			t.Fatal(err)
		}
		dst, err := os.OpenFile(filepath.Join(inbox, item.Name), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		if err != nil {
			src.Close()
			t.Fatal(err)
		}
		n, err := io.Copy(dst, io.LimitReader(src, item.Size+1))
		if err = errors.Join(err, src.Close(), dst.Close()); err != nil || n != item.Size {
			t.Fatal("copy fixture", n, err)
		}
	}
	uid := uint32(os.Geteuid())
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(inbox, alias); err != nil {
		t.Fatal(err)
	}
	if _, _, err := verifiedInputs(alias, uid); err == nil {
		t.Fatal("accepted directory symlink")
	}
	if _, _, err := verifiedInputs(inbox, uid+1); err == nil {
		t.Fatal("accepted unrelated owner")
	}
	link := filepath.Join(inbox, "alias")
	if err := os.Link(filepath.Join(inbox, items[0].Name), link); err != nil {
		t.Fatal(err)
	}
	if _, _, err := verifiedInputs(inbox, uid); err == nil {
		t.Fatal("accepted multiply linked input")
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	cfg := installation{base: root.Name(), prefix: filepath.Join(t.TempDir(), "jb"), inbox: inbox, inboxUID: uid}
	app := filepath.Join(t.TempDir(), "Sileo.app")
	installed := false
	fail := true
	cfg.run = func(exe string, args ...string) ([]byte, error) {
		if exe == filepath.Join(cfg.prefix, "usr/sbin/pwd_mkdb") {
			if got, e := os.Readlink(cfg.prefix); e != nil || got != cfg.staging() {
				t.Fatal("bad staging link")
			}
			for _, n := range []string{"pwd.db", "spwd.db"} {
				if e := writeNew(root, stageDir+"/etc/"+n, "test"); e != nil {
					t.Fatal(e)
				}
			}
			return nil, nil
		}
		if exe != appInstaller {
			t.Fatal("unexpected program")
		}
		switch args[0] {
		case "list":
			if installed {
				return []byte(appID + "\t" + app + "\n"), nil
			}
			return nil, nil
		case "install":
			if len(args) != 3 || args[1] != "custom" {
				t.Fatal(args)
			}
			z, e := zip.OpenReader(args[2])
			if e != nil {
				t.Fatal(e)
			}
			defer z.Close()
			for _, n := range []string{"Info.plist", "Sileo", "Assets.car"} {
				if _, e = fs.Stat(z, "Payload/Sileo.app/"+n); e != nil {
					t.Fatal(e)
				}
			}
			if fail {
				return nil, errors.New("registration failed")
			}
			if e = os.Mkdir(app, 0755); e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(filepath.Join(app, "Sileo"), []byte("installed"), 0755); e != nil {
				t.Fatal(e)
			}
			installed = true
			return nil, nil
		case "remove":
			if len(args) != 2 || args[1] != appID {
				t.Fatal(args)
			}
			installed = false
			return nil, nil
		}
		return nil, fmt.Errorf("unexpected action %v", args)
	}
	if err := cfg.install(root, firmware); err == nil || !strings.Contains(err.Error(), "registration failed") {
		t.Fatal(err)
	}
	for _, n := range []string{storeDir, stageDir, ipaName} {
		if _, e := root.Lstat(n); !errors.Is(e, fs.ErrNotExist) {
			t.Fatal("partial publication", n)
		}
	}
	fail = false
	if err := cfg.install(root, firmware); err != nil {
		t.Fatal(err)
	}
	if !installed {
		t.Fatal("missing app")
	}
	status, err := root.ReadFile(storeDir + "/" + statusFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"Package: firmware\n", "Version: 26.6.2\n", "Package: org.coolstar.sileo\n", "Package: dpkg\n"} {
		if !bytes.Contains(status, []byte(s)) {
			t.Fatal(s)
		}
	}
	if bytes.Contains(status, []byte("libkrw0-plugin")) {
		t.Fatal("unsupported package still required")
	}
	if err := fs.WalkDir(root.FS(), storeDir, func(n string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		info, e := d.Info()
		if e != nil {
			return e
		}
		if info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeDevice) != 0 {
			return fmt.Errorf("unexpected file mode: %s", n)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(app, "Sileo"), []byte("replaced"), 0755); err != nil {
		t.Fatal(err)
	}
	if err = cfg.unregister(root, storeDir); err != nil || !installed {
		t.Fatal("removed unowned app", err)
	}
	if err = os.WriteFile(filepath.Join(app, "Sileo"), []byte("installed"), 0755); err != nil {
		t.Fatal(err)
	}
	if err = cfg.unregister(root, storeDir); err != nil || installed {
		t.Fatal("managed app still installed", err)
	}
}

func TestInstallMetadataLayout(t *testing.T) {
	root := fixtureRoot(t)
	for _, dir := range []string{"Library/dpkg/info", "etc/apt/apt.conf.d", "etc/ssl/certs", "usr/bin", "usr/sbin", "tmp", appDir} {
		if err := root.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
	}
	status := "Package: apt\nStatus: install ok installed\n\nPackage: dpkg\nStatus: install ok installed\n\nPackage: coreutils\nStatus: install ok installed\n\nPackage: libzstd1\nStatus: install ok installed\n\nPackage: ca-certificates\nStatus: install ok installed\n"
	if err := writeNew(root, statusFile, status); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"usr/bin/apt", "usr/bin/dpkg", "usr/sbin/pwd_mkdb", "etc/master.passwd", "etc/ssl/certs/cacert.pem", appDir + "/Info.plist", appDir + "/Sileo"} {
		if err := writeNew(root, name, "stub"); err != nil {
			t.Fatal(err)
		}
	}
	if err := installMetadata(root, "26.6.2", "Package: org.coolstar.sileo\nVersion: 2.5.1\nArchitecture: iphoneos-arm64", []string{"/var/jb/Applications/Sileo.app/Sileo"}); err != nil {
		t.Fatal(err)
	}
	src, err := root.ReadFile("etc/apt/sources.list.d/ellekit.sources")
	if err != nil || string(src) != "Types: deb\nURIs: https://ellekit.space/\nSuites: ./\nComponents:\nSigned-By: /var/jb/etc/apt/keyrings/ellekit.gpg\n" {
		t.Fatalf("ellekit.sources: %q %v", string(src), err)
	}
	// The key in Procursus's signed package verifies ElleKit's InRelease (015D4A9B1D4A2370).
	key, err := root.ReadFile("etc/apt/keyrings/ellekit.gpg")
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(key)) != "a834891bda614cc3bf663f099ee39d420c18bac616dea90cf702c59383b20b60" {
		t.Fatalf("missing or unexpected ElleKit signing key: %v", err)
	}
	for _, repo := range []struct{ name, host, digest string }{
		{"havoc", "havoc.app", "c302d84e55eb1a1354ad741261220b131b944a5b503896798341c5c071e4fc52"},
		{"chariz", "repo.chariz.com", "bba53eaf8b6dedaf50e45910aac4adbb289bb3edeee82d417b424dc9f9819f47"},
	} {
		keyPath := "etc/apt/keyrings/" + repo.name + ".gpg"
		key, err := root.ReadFile(keyPath)
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(key)) != repo.digest {
			t.Fatal(repo.name, err)
		}
		source, err := root.ReadFile("etc/apt/sources.list.d/" + repo.name + ".sources")
		if err != nil || string(source) != "Types: deb\nURIs: https://"+repo.host+"/\nSuites: ./\nComponents:\nSigned-By: /var/jb/"+keyPath+"\n" {
			t.Fatal(repo.name, string(source), err)
		}
	}
	proc, err := root.ReadFile("etc/apt/sources.list.d/procursus.sources")
	if err != nil || !strings.Contains(string(proc), "Suites: 1900\nComponents: main\n") {
		t.Fatal(string(proc), err)
	}
	target, err := os.Readlink(filepath.Join(root.Name(), "Library/MobileSubstrate/DynamicLibraries"))
	if err != nil || target != "../../usr/lib/TweakInject" {
		t.Fatalf("MobileSubstrate symlink: %q %v", target, err)
	}
	if st, err := root.Lstat("Library/LaunchDaemons"); err != nil || !st.IsDir() {
		t.Fatalf("Library/LaunchDaemons missing: %v", err)
	}
}
