// SPDX-License-Identifier: MIT
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	stageDir     = "procursus.new"
	storeDir     = "procursus"
	ipaName      = "Manager.ipa"
	ownerName    = ".sileo-owner"
	appID        = "org.coolstar.SileoStore"
	appInstaller = "/annibale/bin/trollstorehelper"
	marker       = ".annibale-bootstrap"
)

// The settings daemon maps fixed actions to a layout.
// The installation directory, inputs and program names never come from IPC.
type installation struct {
	base, prefix, inbox, roothideParent string
	inboxUID                            uint32
	layout                              string
	run                                 func(string, ...string) ([]byte, error)
}

func invoke(name string, args ...string) ([]byte, error) {
	timeout := 90 * time.Second
	if filepath.Base(name) == "irisin-cli" {
		timeout = 15 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "HOME=/var/root", "TMPDIR=/private/var/tmp", "DISABLE_TWEAKS=1"}
	return cmd.Output()
}

func (in installation) staging() string { return filepath.Join(in.base, stageDir) }

// Short-lived prefix needed by the distribution's user database builder,
// whose LC_RPATH names /var/jb/usr/lib. Only root can enter the staging tree.
func (in installation) prepareAccounts(root *os.Root) error {
	if err := os.Symlink(in.staging(), in.prefix); err != nil {
		return err
	}
	_, err := in.run(filepath.Join(in.prefix, "usr/sbin/pwd_mkdb"), "-p", filepath.Join(in.prefix, "etc/master.passwd"))
	removeErr := in.removeStagingLink()
	if err != nil || removeErr != nil {
		return errors.Join(err, removeErr)
	}
	for _, n := range []string{"etc/pwd.db", "etc/spwd.db"} {
		st, e := root.Lstat(n)
		if e != nil || !st.Mode().IsRegular() || st.Size() == 0 {
			return errors.New("missing account database")
		}
	}
	return nil
}

func (in installation) removeStagingLink() error {
	target, err := os.Readlink(in.prefix)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil || target != in.staging() {
		return errors.New("prefix is already in use")
	}
	return os.Remove(in.prefix)
}

func (in installation) application() (id, executable, record string) {
	if in.layout != "" {
		return "wiki.qaq.irisin", "irisin", ".irisin-owner"
	}
	return appID, "Sileo", ownerName
}

func (in installation) appPath() (string, error) {
	bundleID, executable, _ := in.application()
	list, err := in.run(appInstaller, "list")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(list), "\n") {
		id, p, ok := strings.Cut(line, "\t")
		if ok && strings.EqualFold(id, bundleID) {
			if !filepath.IsAbs(p) || filepath.Clean(p) != p || filepath.Base(p) != executable+".app" {
				return "", errors.New("unrecognized app path")
			}
			return p, nil
		}
	}
	return "", nil
}

// Match the installed executable as well as its container. An independent app
// installation or replacement must survive removal of the managed packages.
func appIdentity(app, executable string) (string, error) {
	f, err := os.OpenFile(filepath.Join(app, executable), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() == 0 || st.Size() > 64<<20 {
		return "", errors.New("invalid installed app")
	}
	h := sha256.New()
	io.WriteString(h, app+"\n")
	if _, err = io.CopyN(h, f, st.Size()); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (in installation) register(stage *os.Root) error {
	_, executable, record := in.application()
	p, err := in.appPath()
	if err != nil {
		return err
	}
	if p != "" {
		if in.layout != "" {
			return fs.ErrExist
		}
		return nil
	}
	ipa, err := stage.OpenFile(ipaName, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer stage.Remove(ipaName)
	writeErr := writeIPA(stage, ipa, "Applications/"+executable+".app")
	if err = errors.Join(writeErr, ipa.Close()); err != nil {
		return err
	}
	if _, err = in.run(appInstaller, "install", "custom", filepath.Join(in.staging(), ipaName)); err != nil {
		var status *exec.ExitError
		if !errors.As(err, &status) || (status.ExitCode() != 182 && status.ExitCode() != 184) {
			return err
		}
	}
	p, err = in.appPath()
	if err != nil || p == "" {
		return errors.New("registration was not confirmed")
	}
	identity, err := appIdentity(p, executable)
	if err != nil {
		return err
	}
	return writeNew(stage, record, identity)
}

func (in installation) unregister(parent *os.Root, dir string) error {
	layout, err := installedLayout(parent, dir)
	if err != nil {
		return err
	}
	in.layout = layout
	bundleID, executable, record := in.application()
	n := dir + "/" + record
	st, err := parent.Lstat(n)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Size() != 64 {
		return errors.New("invalid ownership record")
	}
	owner, err := parent.ReadFile(n)
	if err != nil {
		return err
	}
	p, err := in.appPath()
	if err != nil {
		return err
	}
	if p == "" {
		return nil
	}
	identity, err := appIdentity(p, executable)
	if err != nil {
		return err
	}
	if string(owner) != identity {
		return nil
	}
	if _, err = in.run(appInstaller, "remove", bundleID); err != nil {
		return err
	}
	if p, err = in.appPath(); err != nil || p != "" {
		return errors.New("removal was not confirmed")
	}
	return nil
}

// Directory names alone do not establish ownership, even after an interrupted install.
func managedDirectory(parent *os.Root, dir string) (bool, error) {
	st, err := parent.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !st.IsDir() || st.Mode().Perm()&0022 != 0 || int(st.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return false, fs.ErrExist
	}
	name := dir + "/" + marker
	m, err := parent.Lstat(name)
	if err != nil || !m.Mode().IsRegular() || m.Size() != 2 || m.Mode().Perm()&0022 != 0 ||
		int(m.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() || m.Sys().(*syscall.Stat_t).Nlink != 1 {
		return false, fs.ErrExist
	}
	if _, err := installedLayout(parent, dir); err != nil {
		return false, fs.ErrExist
	}
	return true, nil
}

func (in installation) cleanStage(parent *os.Root) error {
	owned, err := managedDirectory(parent, stageDir)
	if err != nil {
		return err
	}
	target, err := os.Readlink(in.prefix)
	if !errors.Is(err, fs.ErrNotExist) {
		if err != nil || !owned || target != in.staging() {
			return fs.ErrExist
		}
		if err := in.removeStagingLink(); err != nil {
			return err
		}
	}
	if !owned {
		return nil
	}
	if err := in.unregister(parent, stageDir); err != nil {
		return err
	}
	return parent.RemoveAll(stageDir)
}

// Locate the active managed installation, supporting both /private/var/annibale-jb/procursus
// (Sileo, Rootless, and legacy v0.3.10 RootHide) and native RootHide (.jbroot-<16HEX>).
func (in installation) activeStore(parent *os.Root) (storeParent *os.Root, dir, fullPath, layout string, ownedParent bool, err error) {
	_, storeErr := parent.Lstat(storeDir)
	storeExists := storeErr == nil
	if storeErr != nil && !errors.Is(storeErr, fs.ErrNotExist) {
		return nil, "", "", "", false, storeErr
	}
	rhName, rhErr := findRootHideRoot(in.roothideParent)
	if rhErr != nil {
		return nil, "", "", "", false, rhErr
	}
	if storeExists && rhName != "" {
		return nil, "", "", "", false, fs.ErrExist
	}
	if storeExists {
		ok, e := managedDirectory(parent, storeDir)
		if e != nil || !ok {
			return nil, "", "", "", false, fs.ErrExist
		}
		l, e := installedLayout(parent, storeDir)
		if e != nil {
			return nil, "", "", "", false, e
		}
		return parent, storeDir, filepath.Join(in.base, storeDir), l, false, nil
	}
	if rhName != "" {
		rhParent, e := os.OpenRoot(in.roothideParent)
		if e != nil {
			return nil, "", "", "", false, e
		}
		return rhParent, rhName, filepath.Join(in.roothideParent, rhName), "RootHide", true, nil
	}
	return nil, "", "", "", false, fs.ErrNotExist
}

// The live directory is never unpacked into. The next attempt discards only
// the named staging tree, even if dpkg/status was written before a power loss.
func (in installation) install(parent *os.Root, version string) (err error) {
	if _, err = parent.Lstat(storeDir); !errors.Is(err, fs.ErrNotExist) {
		return fs.ErrExist
	}
	if rhName, rhErr := findRootHideRoot(in.roothideParent); rhErr != nil || rhName != "" {
		return fs.ErrExist
	}
	if err = in.cleanStage(parent); err != nil {
		return err
	}
	var bootstrap, deb []byte
	if in.layout != "" {
		deb, err = in.verifiedIrisin()
	} else {
		bootstrap, deb, err = verifiedInputs(in.inbox, in.inboxUID)
	}
	if err != nil {
		return fmt.Errorf("download: %w", err)
	}
	if err = parent.Mkdir(stageDir, 0700); err != nil {
		return err
	}
	if err = writeNew(parent, stageDir+"/"+marker, layoutVersion[in.layout]); err != nil {
		// Only an empty directory created above may be removed without a marker.
		return errors.Join(err, parent.Remove(stageDir))
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, in.cleanStage(parent))
		}
	}()
	stage, err := parent.OpenRoot(stageDir)
	if err != nil {
		return err
	}
	defer stage.Close()
	if in.layout != "" {
		if err = in.expandIrisin(stage, deb, version); err != nil {
			return err
		}
	} else {
		control, files, err := unpack(stage, bootstrap, deb)
		if err != nil {
			return err
		}
		if err = installMetadata(stage, version, control, files); err != nil {
			return err
		}
		if err = in.prepareAccounts(stage); err != nil {
			return fmt.Errorf("account database: %w", err)
		}
	}
	if err = in.register(stage); err != nil {
		return fmt.Errorf("registration: %w", err)
	}
	if in.layout == "RootHide" {
		if err = repairRootHide(stage, in.staging(), nil); err != nil {
			return err
		}
		if err = parent.Chmod(stageDir, 0755); err != nil {
			return err
		}
		if in.roothideParent == "" {
			return errors.New("missing roothide parent")
		}
		if err = os.MkdirAll(in.roothideParent, 0755); err != nil {
			return err
		}
		jbName, err := generateJBRootName()
		if err != nil {
			return err
		}
		jbRootPath := filepath.Join(in.roothideParent, jbName)
		if err = os.Rename(in.staging(), jbRootPath); err != nil {
			return err
		}
		if appPath, aerr := in.appPath(); aerr == nil && appPath != "" {
			_ = linkIrisinAppJBRoot(appPath, jbRootPath)
		}
		return nil
	}
	if err = parent.Chmod(stageDir, 0755); err != nil {
		return err
	}
	return parent.Rename(stageDir, storeDir)
}

func (in installation) execute(action string) error {
	if action == "install" {
		if err := os.Mkdir(in.base, 0755); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
	}
	st, err := os.Lstat(in.base)
	if err != nil {
		if action == "remove" && errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	if !st.IsDir() || st.Mode().Perm()&0022 != 0 || int(st.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return errors.New("untrusted installation directory")
	}
	parent, err := os.OpenRoot(in.base)
	if err != nil {
		return err
	}
	defer parent.Close()
	if opened, e := parent.Stat("."); e != nil || !os.SameFile(st, opened) {
		return errors.New("installation directory changed")
	}
	lock, err := parent.OpenFile(".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	if action == "remove" {
		if err = in.cleanStage(parent); err != nil {
			return err
		}
		storeParent, dir, fullPath, _, ownedParent, err := in.activeStore(parent)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if ownedParent {
			defer storeParent.Close()
		}
		if err = in.unregister(storeParent, dir); err != nil {
			return err
		}
		return unregisterRootApps(fullPath, in.run)
	}
	f, err := os.Open("/System/Library/CoreServices/SystemVersion.plist")
	if err != nil {
		return err
	}
	version, err := systemVersion(f)
	f.Close()
	if err != nil {
		return err
	}
	return in.install(parent, version)
}

func main() {
	if len(os.Args) != 2 || os.Geteuid() != 0 {
		os.Exit(2)
	}
	in := installation{base: "/private/var/annibale-jb", prefix: "/private/var/jb",
		inbox: "/private/var/tmp/annibale-jb-stage", roothideParent: roothideParentDefault, inboxUID: 501, run: invoke}
	if err := in.dispatch(os.Args[1]); err != nil {
		// Return a bounded failure class. No archive names, user paths or subprocess output cross IPC.
		switch {
		case errors.Is(err, syscall.ENOSPC):
			os.Exit(10)
		case errors.Is(err, fs.ErrExist):
			os.Exit(11)
		case strings.HasPrefix(err.Error(), "download:"):
			os.Exit(12)
		case strings.HasPrefix(err.Error(), "account database:"):
			os.Exit(13)
		case strings.HasPrefix(err.Error(), "registration:"):
			os.Exit(14)
		default:
			os.Exit(15)
		}
	}
}
