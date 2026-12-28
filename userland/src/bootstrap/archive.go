// SPDX-License-Identifier: MIT
package main

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strconv"
	"strings"
	"syscall"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
)

//go:embed packages.json
var manifest []byte

type source struct {
	Name   string
	Size   int64
	SHA256 string
	URL    string
}

// Verify both inputs before creating any installation files. The files are
// supplied by mobile, so the decoder consumes only the bytes that were hashed.
func verifiedInputs(inbox string, owner uint32) (bootstrap, deb []byte, err error) {
	var items []source
	if err := json.Unmarshal(manifest, &items); err != nil || len(items) != 2 {
		return nil, nil, errors.New("invalid package manifest")
	}
	files, err := verifySources(inbox, owner, items)
	if err != nil {
		return nil, nil, err
	}
	return files[0], files[1], nil
}

func verifySources(inbox string, owner uint32, items []source) ([][]byte, error) {
	dir, err := os.Lstat(inbox)
	if err != nil || !dir.IsDir() || dir.Mode().Perm() != 0700 || dir.Sys().(*syscall.Stat_t).Uid != owner {
		return nil, errors.New("untrusted download directory")
	}
	root, err := os.OpenRoot(inbox)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(dir, opened) || opened.Mode().Perm() != 0700 || opened.Sys().(*syscall.Stat_t).Uid != owner {
		return nil, errors.New("download directory changed")
	}
	files := make([][]byte, len(items))
	for i, s := range items {
		entry, err := root.Lstat(s.Name)
		if err != nil || !entry.Mode().IsRegular() || entry.Size() != s.Size {
			return nil, fmt.Errorf("invalid file size or type for %s", s.Name)
		}
		f, err := root.OpenFile(s.Name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return nil, err
		}
		st, err := f.Stat()
		if err != nil || !os.SameFile(entry, st) || !st.Mode().IsRegular() || st.Size() != s.Size ||
			st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != owner || st.Sys().(*syscall.Stat_t).Nlink != 1 {
			f.Close()
			return nil, fmt.Errorf("untrusted package file %s", s.Name)
		}
		b := make([]byte, s.Size)
		_, err = io.ReadFull(f, b)
		f.Close()
		sum := sha256.Sum256(b)
		if err != nil || hex.EncodeToString(sum[:]) != s.SHA256 {
			return nil, fmt.Errorf("checksum mismatch for %s", s.Name)
		}
		files[i] = b
	}
	return files, nil
}

// The pinned Debian package uses the standard short-name ar format.
func debParts(b []byte) (control, data []byte, err error) {
	if !bytes.HasPrefix(b, []byte("!<arch>\n")) {
		return nil, nil, errors.New("missing ar header")
	}
	b = b[8:]
	for _, want := range []string{"debian-binary", "control.tar.xz", "data.tar.xz"} {
		if len(b) < 60 || string(b[58:60]) != "\x60\n" || strings.TrimSuffix(strings.TrimSpace(string(b[:16])), "/") != want {
			return nil, nil, fmt.Errorf("invalid deb member %s", want)
		}
		n, e := strconv.ParseUint(strings.TrimSpace(string(b[48:58])), 10, 32)
		b = b[60:]
		if e != nil || n == 0 || uint64(len(b)) < n+(n&1) {
			return nil, nil, fmt.Errorf("invalid member length for %s", want)
		}
		switch want {
		case "debian-binary":
			if string(b[:n]) != "2.0\n" {
				return nil, nil, errors.New("unsupported deb format")
			}
		case "control.tar.xz":
			control = b[:n]
		case "data.tar.xz":
			data = b[:n]
		}
		b = b[n+(n&1):]
	}
	if len(b) != 0 {
		return nil, nil, errors.New("unexpected deb member")
	}
	return control, data, nil
}

func xzStream(data []byte) (io.Reader, error) {
	return (xz.ReaderConfig{DictCap: 32 << 20}).NewReader(bytes.NewReader(data))
}

func readControl(archive []byte) (string, error) {
	r, err := xzStream(archive)
	if err != nil {
		return "", err
	}
	tr := tar.NewReader(io.LimitReader(r, 1<<20))
	var control string
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return "", e
		}
		if strings.TrimPrefix(h.Name, "./") != "control" {
			continue
		}
		if control != "" || !h.FileInfo().Mode().IsRegular() || h.Size > 65536 {
			return "", errors.New("bad control stanza")
		}
		text, e := io.ReadAll(tr)
		if e != nil {
			return "", e
		}
		control = strings.TrimSpace(string(text))
	}
	if control == "" || strings.Contains(control, "\n\n") {
		return "", errors.New("unexpected control stanza")
	}
	return control, nil
}

// All archive entries are under var/jb. Reject unsafe paths before cleaning.
func entryName(h *tar.Header) (string, error) {
	name := strings.TrimPrefix(h.Name, "./")
	if h.Typeflag == tar.TypeDir {
		name = strings.TrimSuffix(name, "/")
	}
	if h.Typeflag == tar.TypeDir && (h.Name == "./" || name == "." || name == "var" || name == "var/jb") {
		return "", nil
	}
	rel, ok := strings.CutPrefix(name, "var/jb/")
	if !ok || rel == "." || !fs.ValidPath(rel) || strings.ContainsAny(rel, "\x00\r\n\\") || len(rel) > 1000 {
		return "", fmt.Errorf("bad path %q", h.Name)
	}
	return rel, nil
}

func linkTarget(name, target string) (string, error) {
	if target == "" || strings.ContainsAny(target, "\x00\r\n\\") {
		return "", errors.New("empty or invalid link")
	}
	if path.IsAbs(target) {
		if !strings.HasPrefix(target, "/var/jb/") || path.Clean(target) != target {
			return "", errors.New("external link")
		}
		up := strings.Repeat("../", strings.Count(name, "/"))
		target = up + strings.TrimPrefix(target, "/var/jb/")
	}
	resolved := path.Join(path.Dir(name), target)
	if !fs.ValidPath(resolved) {
		return "", errors.New("link outside prefix")
	}
	return target, nil
}

type archiveTree struct {
	root         *os.Root
	dirs         map[string]bool
	bytes        int64
	count        int
	irisinLayout string
}

func (t *archiveTree) extract(stream io.Reader, app bool) ([]string, error) {
	var paths []string
	// Each tar is streamed into a new, private directory. Keep aliases out of
	// parent positions, including when a second archive overlays the first.
	tr := tar.NewReader(stream)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if t.irisinLayout != "" {
			if h.Typeflag != tar.TypeDir && h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeRegA {
				return nil, errors.New("unexpected Irisin entry type")
			}
			if t.irisinLayout == "RootHide" && h.Name != "." && h.Name != "./" {
				h.Name = "var/jb/" + strings.TrimPrefix(h.Name, "./")
			}
		}
		name, err := entryName(h)
		if err != nil {
			return nil, err
		}
		if name == "" {
			continue
		}
		if app && name != "Applications" && name != "Applications/Sileo.app" && !strings.HasPrefix(name, "Applications/Sileo.app/") {
			return nil, errors.New("unexpected Sileo path")
		}
		t.count++
		if t.count > 12000 || h.Size < 0 || h.Size > maxBytes-t.bytes {
			return nil, errors.New("installation size limit")
		}
		t.bytes += h.Size
		if parent := path.Dir(name); parent != "." && !t.dirs[parent] {
			return nil, fmt.Errorf("missing or unsafe parent for %s", name)
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if !t.dirs[name] {
				if err = t.root.Mkdir(name, 0755); err != nil {
					return nil, err
				}
				t.dirs[name] = true
			}
		case tar.TypeSymlink:
			// Procursus ships this link to the host time zone outside the prefix.
			if name == "etc/localtime" && h.Linkname == "/var/db/timezone/localtime" {
				continue
			}
			target, e := linkTarget(name, h.Linkname)
			if e != nil {
				return nil, fmt.Errorf("%s: %w", name, e)
			}
			if e = t.root.Symlink(target, name); e != nil {
				return nil, e
			}
		case tar.TypeReg, tar.TypeRegA:
			mode := fs.FileMode(h.Mode) & 0755
			f, e := t.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, mode)
			if e != nil {
				return nil, e
			}
			_, e = io.CopyN(f, tr, h.Size)
			closeErr := f.Close()
			if e != nil {
				return nil, e
			}
			if closeErr != nil {
				return nil, closeErr
			}
		default:
			return nil, fmt.Errorf("unsupported tar entry %q", name)
		}
		if app || t.irisinLayout != "" {
			prefix := "/var/jb/"
			if t.irisinLayout == "RootHide" {
				prefix = "/"
			}
			paths = append(paths, prefix+name)
		}
	}
	// The compression stream can fail after tar's end markers.
	if _, err := io.Copy(io.Discard, stream); err != nil {
		return nil, err
	}
	return paths, nil
}

const maxBytes = 160 << 20

func unpack(root *os.Root, bootstrap, deb []byte) (string, []string, error) {
	ctrl, data, err := debParts(deb)
	if err != nil {
		return "", nil, err
	}
	stanza, err := readControl(ctrl)
	if err != nil {
		return "", nil, err
	}
	if !strings.HasPrefix(stanza, "Package: org.coolstar.sileo\n") || !strings.Contains(stanza, "\nArchitecture: iphoneos-arm64\n") {
		return "", nil, errors.New("unexpected Sileo metadata")
	}
	tree := &archiveTree{root: root, dirs: make(map[string]bool)}
	z, err := zstd.NewReader(bytes.NewReader(bootstrap), zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(64<<20))
	if err != nil {
		return "", nil, err
	}
	_, err = tree.extract(z, false)
	z.Close()
	if err != nil {
		return "", nil, fmt.Errorf("Procursus: %w", err)
	}
	x, err := xzStream(data)
	if err != nil {
		return "", nil, err
	}
	files, err := tree.extract(x, true)
	if err != nil {
		return "", nil, fmt.Errorf("Sileo: %w", err)
	}
	return stanza, files, nil
}
