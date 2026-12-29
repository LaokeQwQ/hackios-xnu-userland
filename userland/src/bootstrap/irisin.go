// SPDX-License-Identifier: MIT
package main

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

//go:embed irisin.json
var irisinManifest []byte

// Version 1 belongs to the original Procursus/Sileo installation.
var layoutVersion = map[string]string{"": "1\n", "Rootless": "2\n", "RootHide": "3\n"}

func installedLayout(parent *os.Root, dir string) (string, error) {
	b, err := parent.ReadFile(dir + "/" + marker)
	if err != nil {
		return "", err
	}
	for layout, v := range layoutVersion {
		if string(b) == v {
			return layout, nil
		}
	}
	return "", fs.ErrExist
}

type irisinAsset struct {
	source
	Architecture string
	Version      string
}

func irisinSource(layout string) (irisinAsset, error) {
	var m struct {
		Version            string
		RootHide, Rootless irisinAsset
	}
	if err := json.Unmarshal(irisinManifest, &m); err != nil {
		return irisinAsset{}, err
	}
	s, arch := m.RootHide, "iphoneos-arm64e"
	if layout == "Rootless" {
		s, arch = m.Rootless, "iphoneos-arm64"
	} else if layout != "RootHide" {
		return irisinAsset{}, errors.New("unknown layout")
	}
	if s.Architecture != arch || s.Size <= 0 || s.Size > 64<<20 || m.Version == "" || strings.Trim(m.Version, ".0123456789") != "" {
		return irisinAsset{}, errors.New("invalid Irisin manifest")
	}
	s.Version = m.Version
	s.Name = "wiki.qaq.irisin_" + s.Version + "_" + arch + ".deb"
	return s, nil
}

func (in installation) verifiedIrisin() ([]byte, error) {
	s, err := irisinSource(in.layout)
	if err != nil {
		return nil, err
	}
	files, err := verifySources(in.inbox, in.inboxUID, []source{s.source})
	if err != nil {
		return nil, err
	}
	return files[0], nil
}

// These three executables are identical in the two pinned release archives.
var irisinExecutables = map[string]string{
	"usr/libexec/irisind":        "4403aa0b505b0e590e50df1748f268a54958a8f7ea9e06c1056204e0112f496e",
	"usr/libexec/irisin-install": "da879a31aabf44cb7109bf98daef38b29966065d3732259ed5625bd17f34d5da",
	"usr/bin/irisin-cli":         "7dcf970225632d376fe0056160b2c7adf5f3ac12406f3ff4a7819be03c01de4c",
}

func checkTools(root *os.Root) error {
	for _, name := range []string{".", "usr", "usr/bin", "usr/libexec"} {
		st, e := root.Lstat(name)
		if e != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 || int(st.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
			return errors.New("untrusted tool directory")
		}
	}
	for name, expected := range irisinExecutables {
		st, e := root.Lstat(name)
		if e != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > 32<<20 || st.Mode().Perm()&0122 != 0100 || int(st.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() || st.Sys().(*syscall.Stat_t).Nlink != 1 {
			return fmt.Errorf("invalid tool %s", name)
		}
		data, e := root.ReadFile(name)
		if e != nil {
			return e
		}
		digest := sha256.Sum256(data)
		if hex.EncodeToString(digest[:]) != expected {
			return errors.New("unexpected Irisin tool digest")
		}
	}
	return nil
}

func (in installation) expandIrisin(stage *os.Root, deb []byte, firmware string) error {
	asset, err := irisinSource(in.layout)
	if err != nil {
		return err
	}
	control, data, err := debParts(deb)
	if err != nil {
		return err
	}
	fields, err := readControl(control)
	if err != nil {
		return err
	}
	for _, field := range []string{"Package: wiki.qaq.irisin", "Architecture: " + asset.Architecture, "Version: " + asset.Version} {
		if !strings.Contains("\n"+fields+"\n", "\n"+field+"\n") {
			return errors.New("Irisin control mismatch")
		}
	}
	reader, err := xzStream(data)
	if err != nil {
		return err
	}
	tree := archiveTree{root: stage, dirs: map[string]bool{}, irisinLayout: in.layout}
	files, err := tree.extract(reader, false)
	if err != nil {
		return err
	}
	if err = checkTools(stage); err != nil {
		return err
	}
	for _, file := range []string{"Applications/irisin.app/Info.plist", "Applications/irisin.app/irisin", "Library/LaunchDaemons/wiki.qaq.irisind.plist"} {
		st, e := stage.Lstat(file)
		if e != nil || !st.Mode().IsRegular() || st.Size() == 0 {
			return errors.New("incomplete Irisin package")
		}
	}
	for _, dir := range []string{infoDir, "var/lib/apt/lists/partial", "var/cache/apt/archives/partial", "etc/apt/sources.list.d", "usr/lib", "tmp"} {
		if err = stage.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	if err = stage.Chmod("tmp", os.ModeSticky|0777); err != nil {
		return err
	}
	status := "Package: firmware\nStatus: install ok installed\nPriority: required\nArchitecture: " + asset.Architecture + "\nVersion: " + firmware + "\nDescription: iOS firmware\n\n" + fields + "\nStatus: install ok installed\n\n"
	if err = writeNew(stage, statusFile, status); err != nil {
		return err
	}
	if err = writeNew(stage, infoDir+"wiki.qaq.irisin.list", strings.Join(files, "\n")+"\n"); err != nil {
		return err
	}
	if in.layout == "Rootless" {
		return installRootlessSources(stage)
	}
	return nil
}

func (in installation) dispatch(action string) error {
	switch action {
	case "jb-status":
		state, err := settingsState()
		if err != nil {
			return err
		}
		for _, line := range strings.Split(state, "\n") {
			if strings.HasPrefix(line, "jb_") || strings.HasPrefix(line, "irisin_") || strings.HasPrefix(line, "safemode_active=") {
				fmt.Println(line)
			}
		}
		return nil
	case "install", "remove":
		return in.execute(action)
	case "irisin-rootless":
		in.layout = "Rootless"
	case "irisin-roothide":
		in.layout = "RootHide"
	case "serve-irisin", "owngoal", "stop-irisin":
		return in.irisinService(action)
	default:
		return errors.New("unknown package action")
	}
	return in.execute("install")
}

func (in installation) installBase(layout, storePath string) error {
	repos := []string{"deb https://stripe.owngoal.dev 1900 main", "https://apt.owngoal.dev"}
	if layout == "Rootless" {
		repos = []string{"deb https://apt.procurs.us " + procursusSuite + " main", "https://apt.owngoal.dev"}
	}
	args := []string{"install", "-y", "--bootstrap-install"}
	for _, repo := range repos {
		args = append(args, "--repository", repo)
	}
	_, err := in.run(filepath.Join(storePath, "usr/bin/irisin-cli"), append(args, "owngoal-bootstrap-vphone")...)
	return err
}
