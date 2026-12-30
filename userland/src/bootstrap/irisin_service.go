// SPDX-License-Identifier: MIT
package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

func settingsState() (string, error) {
	conn, err := net.DialTimeout("unix", "/private/var/run/annibale-settingsd.sock", 3*time.Second)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if err = conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return "", err
	}
	if _, err = io.WriteString(conn, "GET_STATE\n"); err != nil {
		return "", err
	}
	state, err := io.ReadAll(io.LimitReader(conn, 8192))
	return string(state), err
}

func allowIrisin(state, layout string) bool {
	if (layout != "Rootless" && layout != "RootHide") || !strings.HasPrefix(state, "OK\n") || !strings.HasSuffix(state, "\nEND\n") {
		return false
	}
	linked := "jb_linked=1"
	if layout == "RootHide" {
		linked = "jb_linked=0"
	}
	for _, field := range []string{"safemode_active=0", "jb_present=1", "jb_enabled=1", "jb_conflict=0", linked, "jb_layout=" + strings.TrimSpace(layoutVersion[layout])} {
		if !strings.Contains(state, "\n"+field+"\n") {
			return false
		}
	}
	return true
}

// The lock is inherited by the launchd job across exec. A stale PID file must
// never cause a signal to be sent to a process that reused a previous PID.
func daemonLock(parent *os.Root, stop bool) (*os.File, error) {
	f, err := parent.OpenFile(".irisin-service", os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	success := false
	defer func() {
		if !success {
			f.Close()
		}
	}()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Sys().(*syscall.Stat_t).Nlink != 1 || st.Mode().Perm() != 0600 {
		return nil, fs.ErrPermission
	}
	if !stop {
		lock := syscall.Flock_t{Type: syscall.F_WRLCK, Whence: io.SeekStart}
		if err = syscall.FcntlFlock(f.Fd(), syscall.F_SETLK, &lock); err != nil {
			return nil, err
		}
		if _, _, e := syscall.Syscall(syscall.SYS_FCNTL, f.Fd(), syscall.F_SETFD, 0); e != 0 {
			return nil, e
		}
		success = true
		return f, nil
	}
	for i := 0; i < 80; i++ {
		lock := syscall.Flock_t{Type: syscall.F_WRLCK, Whence: io.SeekStart}
		if err = syscall.FcntlFlock(f.Fd(), syscall.F_GETLK, &lock); err != nil {
			return nil, err
		}
		if lock.Type == syscall.F_UNLCK {
			return nil, nil
		}
		if lock.Pid <= 1 {
			return nil, fs.ErrPermission
		}
		if i == 0 {
			if err = syscall.Kill(int(lock.Pid), syscall.SIGTERM); err != nil && err != syscall.ESRCH {
				return nil, err
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	return nil, errors.New("Irisin is still running")
}

func (in installation) irisinService(action string) error {
	st, err := os.Lstat(in.base)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 || int(st.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return fs.ErrPermission
	}
	parent, err := os.OpenRoot(in.base)
	if err != nil {
		return err
	}
	defer parent.Close()
	if opened, e := parent.Stat("."); e != nil || !os.SameFile(st, opened) {
		return fs.ErrPermission
	}
	storeParent, dir, fullPath, layout, ownedParent, err := in.activeStore(parent)
	if err != nil || layout == "" {
		return fs.ErrPermission
	}
	if ownedParent {
		defer storeParent.Close()
	}
	if action == "stop-irisin" {
		_, err = daemonLock(parent, true)
		return err
	}
	if action == "serve-irisin" {
		lock, e := daemonLock(parent, false)
		if e != nil {
			return e
		}
		defer lock.Close()
		defer runtime.KeepAlive(lock)
	}
	root, err := storeParent.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	if err = checkTools(root); err != nil {
		return err
	}
	state, err := settingsState()
	if err != nil || !allowIrisin(state, layout) {
		return fs.ErrPermission
	}
	switch action {
	case "owngoal":
		if layout == "RootHide" {
			if err = ensureRootHideLinks(root); err != nil {
				return err
			}
		}
		if err = in.installBase(layout, fullPath); err != nil {
			return err
		}
		if layout == "RootHide" {
			if appPath, aerr := in.appPath(); aerr == nil && appPath != "" {
				_ = linkIrisinAppJBRoot(appPath, fullPath)
			}
			return repairRootHide(root, fullPath, in.run)
		}
		return nil
	case "serve-irisin":
		if layout == "RootHide" {
			_ = repairRootHide(root, fullPath, in.run)
			if appPath, aerr := in.appPath(); aerr == nil && appPath != "" {
				_ = linkIrisinAppJBRoot(appPath, fullPath)
			}
		}
		daemon := filepath.Join(fullPath, "usr/libexec/irisind")
		return syscall.Exec(daemon, []string{daemon}, os.Environ())
	default:
		return fmt.Errorf("invalid Irisin service action")
	}
}
