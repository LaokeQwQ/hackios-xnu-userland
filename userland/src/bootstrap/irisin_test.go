// SPDX-License-Identifier: MIT
package main

import (
	"archive/zip"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestIrisinServiceState(t *testing.T) {
	for _, layout := range []string{"Rootless", "RootHide"} {
		link := "1"
		if layout == "RootHide" {
			link = "0"
		}
		state := "OK\nsafemode_active=0\njb_present=1\njb_enabled=1\njb_conflict=0\njb_linked=" + link + "\njb_layout=" + layoutVersion[layout] + "END\n"
		if !allowIrisin(state, layout) {
			t.Fatal(layout)
		}
		for _, field := range []string{"safemode_active=0", "jb_present=1", "jb_enabled=1", "jb_conflict=0", "jb_linked=" + link, "jb_layout="} {
			if allowIrisin(strings.Replace(state, field, "", 1), layout) {
				t.Fatal("invalid state allowed", layout, field)
			}
		}
	}
}

func TestIrisinDistribution(t *testing.T) {
	inputs := os.Getenv("ANNIBALE_IRISIN_INPUTS")
	if runtime.GOOS == "ios" {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		inputs = filepath.Dir(exe)
	}
	if inputs == "" {
		t.Skip("set ANNIBALE_IRISIN_INPUTS for Irisin 5.2.2")
	}
	for _, layout := range []string{"RootHide", "Rootless"} {
		t.Run(layout, func(t *testing.T) {
			asset, err := irisinSource(layout)
			if err != nil {
				t.Fatal(err)
			}
			parent := fixtureRoot(t)
			inbox := t.TempDir()
			if err = os.Chmod(inbox, 0700); err != nil {
				t.Fatal(err)
			}
			src, err := os.ReadFile(filepath.Join(inputs, asset.Name))
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(filepath.Join(inbox, asset.Name), src, 0600); err != nil {
				t.Fatal(err)
			}
			app := filepath.Join(t.TempDir(), "irisin.app")
			registered := false
			in := installation{layout: layout, base: parent.Name(), prefix: filepath.Join(t.TempDir(), "jb"), inbox: inbox, inboxUID: uint32(os.Geteuid())}
			in.run = func(cmd string, args ...string) ([]byte, error) {
				if cmd != appInstaller {
					t.Fatalf("unexpected execution %s", cmd)
				}
				switch args[0] {
				case "install":
					z, e := zip.OpenReader(args[2])
					if e != nil {
						return nil, e
					}
					defer z.Close()
					if _, e = fs.Stat(z, "Payload/irisin.app/irisin"); e != nil {
						return nil, e
					}
					if e = os.Mkdir(app, 0755); e != nil {
						return nil, e
					}
					registered = true
					return nil, os.WriteFile(filepath.Join(app, "irisin"), []byte("registered"), 0755)
				case "list":
					if registered {
						return []byte("wiki.qaq.irisin\t" + app + "\n"), nil
					}
					return nil, nil
				case "remove":
					if args[1] != "wiki.qaq.irisin" {
						t.Fatal(args)
					}
					registered = false
					return nil, nil
				}
				t.Fatal(args)
				return nil, nil
			}
			if err = in.install(parent, "26.6.2"); err != nil {
				t.Fatal(err)
			}
			if got, e := installedLayout(parent, storeDir); e != nil || got != layout || !registered {
				t.Fatal(got, e)
			}
			if _, e := os.Lstat(in.prefix); !errors.Is(e, fs.ErrNotExist) {
				t.Fatal("unexpected active prefix")
			}
			if err = in.install(parent, "26.6.2"); !errors.Is(err, fs.ErrExist) {
				t.Fatal("overwrote installation", err)
			}
			if err = in.unregister(parent, storeDir); err != nil || registered {
				t.Fatal("remove", err)
			}
			t.Logf("%s: verified %d bytes; extracted, packaged, checked ownership and removed test registration", layout, len(src))
		})
	}
}

func TestIrisinDeviceState(t *testing.T) {
	if runtime.GOOS != "ios" {
		t.Skip("requires the device settings service")
	}
	state, err := settingsState()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(state, "OK\n") || !strings.HasSuffix(state, "\nEND\n") {
		t.Fatal("incomplete settings reply")
	}
	for _, line := range strings.Split(state, "\n") {
		if strings.HasPrefix(line, "jb_") || strings.HasPrefix(line, "safemode_active=") || strings.HasPrefix(line, "irisin_") {
			t.Log(line)
		}
	}
}
