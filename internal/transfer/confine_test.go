package transfer

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/nealk/ers/internal/efs"
)

// pausingFS blocks the first time the named source file is opened, giving
// a test a deterministic window in which to disturb the destination.
type pausingFS struct {
	efs.Local
	pauseOn string
	paused  chan struct{}
	release chan struct{}
	once    sync.Once
}

func (f *pausingFS) Open(p string) (io.ReadCloser, error) {
	if p == f.pauseOn {
		f.once.Do(func() { close(f.paused) })
		<-f.release
	}
	return f.Local.Open(p)
}

// The per-path symlink check only ever inspected the final component of a
// destination path, and it ran separately from the write it guarded. That
// leaves an intermediate directory that passed its own check earlier in
// the copy free to become a symlink before the file beneath it is written:
// re-checking the leaf then resolves straight through the new link.
// Confinement closes both halves, because os.Root resolves every component
// against a directory handle taken before the swap.
func TestSymlinkSwappedInMidCopyCannotRedirectWrite(t *testing.T) {
	root := t.TempDir()
	srcDir := filepath.Join(root, "src")
	dstDir := filepath.Join(root, "dst")
	outside := filepath.Join(root, "outside")

	// outside/b must already exist, so that dst/a/b still resolves to a
	// real directory once dst/a becomes a symlink to outside.
	for _, dir := range []string{filepath.Join(srcDir, "a", "b"), dstDir, filepath.Join(outside, "b")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	srcFile := filepath.Join(srcDir, "a", "b", "payload.txt")
	if err := os.WriteFile(srcFile, []byte("sensitive"), 0o600); err != nil {
		t.Fatalf("write source: %v", err)
	}

	fsys := &pausingFS{
		pauseOn: srcFile,
		paused:  make(chan struct{}),
		release: make(chan struct{}),
	}
	done := make(chan error, 1)
	go func() {
		done <- Run(
			Endpoint{FS: fsys, Path: srcDir},
			Endpoint{FS: efs.NewLocal(), Path: dstDir},
			Options{Recursive: true, Out: &bytes.Buffer{}},
		)
	}()

	select {
	case <-fsys.paused:
	case <-time.After(5 * time.Second):
		t.Fatal("copy never reached the source file")
	}

	// dst/a and dst/a/b have been created and individually checked by now.
	// Swap the intermediate directory for a symlink out of the tree.
	if err := os.RemoveAll(filepath.Join(dstDir, "a")); err != nil {
		t.Fatalf("remove staged directory: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(dstDir, "a")); err != nil {
		close(fsys.release)
		<-done
		t.Skip("symlinks unsupported on this platform:", err)
	}
	close(fsys.release)

	select {
	case err := <-done:
		t.Logf("Run err = %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("copy did not finish")
	}

	entries, err := os.ReadDir(filepath.Join(outside, "b"))
	if err != nil {
		t.Fatalf("read outside dir: %v", err)
	}
	if len(entries) != 0 {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("write escaped the destination tree: %v created under %s", names, filepath.Join(outside, "b"))
	}
}

// A symlink inside the destination tree must not be able to redirect a
// write outside it. The destination is confined with os.Root, which
// resolves every path against a held directory handle, so an escaping
// symlink is refused rather than followed.
func TestRecursiveCopyCannotEscapeDestinationViaSymlink(t *testing.T) {
	root := t.TempDir()
	srcDir := filepath.Join(root, "src")
	dstDir := filepath.Join(root, "dst")
	outside := filepath.Join(root, "outside")

	for _, dir := range []string{filepath.Join(srcDir, "sub"), dstDir, outside} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	if err := os.WriteFile(filepath.Join(srcDir, "sub", "payload.txt"), []byte("sensitive"), 0o600); err != nil {
		t.Fatalf("write source: %v", err)
	}

	// Stand in for an attacker who owns part of the destination tree: the
	// subdirectory the copy is about to write into is already a symlink
	// pointing out of the tree.
	if err := os.Symlink(outside, filepath.Join(dstDir, "sub")); err != nil {
		t.Skip("symlinks unsupported on this platform:", err)
	}

	local := efs.NewLocal()
	err := Run(
		Endpoint{FS: local, Path: srcDir},
		Endpoint{FS: local, Path: dstDir},
		Options{Recursive: true, Out: &bytes.Buffer{}},
	)
	t.Logf("Run err = %v", err)

	escaped := filepath.Join(outside, "payload.txt")
	if _, serr := os.Stat(escaped); serr == nil {
		t.Fatalf("write escaped the destination tree to %s", escaped)
	}
}

// The same guarantee for a single-file copy: the confinement root is the
// destination's parent directory.
func TestSingleFileCopyCannotEscapeDestinationViaSymlink(t *testing.T) {
	root := t.TempDir()
	dstDir := filepath.Join(root, "dst")
	outside := filepath.Join(root, "outside")
	for _, dir := range []string{dstDir, outside} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	src := filepath.Join(root, "src.txt")
	if err := os.WriteFile(src, []byte("sensitive"), 0o600); err != nil {
		t.Fatalf("write source: %v", err)
	}
	if err := os.Symlink(filepath.Join(outside, "target.txt"), filepath.Join(dstDir, "out.txt")); err != nil {
		t.Skip("symlinks unsupported on this platform:", err)
	}

	local := efs.NewLocal()
	err := Run(
		Endpoint{FS: local, Path: src},
		Endpoint{FS: local, Path: filepath.Join(dstDir, "out.txt")},
		Options{Out: &bytes.Buffer{}},
	)
	if err == nil {
		t.Fatal("copy onto a destination symlink was accepted")
	}
	t.Logf("Run err = %v", err)

	if _, serr := os.Stat(filepath.Join(outside, "target.txt")); serr == nil {
		t.Fatal("write escaped through the destination symlink")
	}
}

// Confinement must not disturb ordinary copies, including destinations
// reached through a symlink the user named themselves. /tmp and /var are
// symlinks on macOS, so refusing those outright would break normal use.
func TestConfinementAllowsUserNamedSymlinkedDestination(t *testing.T) {
	root := t.TempDir()
	srcDir := filepath.Join(root, "src")
	realDst := filepath.Join(root, "real-dst")
	for _, dir := range []string{srcDir, realDst} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	if err := os.WriteFile(filepath.Join(srcDir, "file.txt"), []byte("payload"), 0o600); err != nil {
		t.Fatalf("write source: %v", err)
	}
	linkedDst := filepath.Join(root, "linked-dst")
	if err := os.Symlink(realDst, linkedDst); err != nil {
		t.Skip("symlinks unsupported on this platform:", err)
	}

	local := efs.NewLocal()
	// The destination is reached *through* the user-named symlink, one
	// level below it, which is the case an over-strict check would break.
	if err := Run(
		Endpoint{FS: local, Path: srcDir},
		Endpoint{FS: local, Path: filepath.Join(linkedDst, "nested")},
		Options{Recursive: true, Out: &bytes.Buffer{}},
	); err != nil {
		t.Fatalf("Run through a user-named symlinked destination: %v", err)
	}

	got, err := os.ReadFile(filepath.Join(realDst, "nested", "file.txt"))
	if err != nil {
		t.Fatalf("read copied file: %v", err)
	}
	if string(got) != "payload" {
		t.Fatalf("copied contents = %q, want %q", got, "payload")
	}
}

// Confined output must be created with a restrictive mode from the start,
// not widened and then narrowed after the data is written.
func TestConfinedOutputIsNotWorldReadable(t *testing.T) {
	root := t.TempDir()
	srcDir := filepath.Join(root, "src")
	dstDir := filepath.Join(root, "dst")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatalf("mkdir source: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "file.txt"), []byte("payload"), 0o644); err != nil {
		t.Fatalf("write source: %v", err)
	}

	local := efs.NewLocal()
	if err := Run(
		Endpoint{FS: local, Path: srcDir},
		Endpoint{FS: local, Path: dstDir},
		Options{Recursive: true, Out: &bytes.Buffer{}},
	); err != nil {
		t.Fatalf("Run: %v", err)
	}

	info, err := os.Stat(filepath.Join(dstDir, "file.txt"))
	if err != nil {
		t.Fatalf("stat output: %v", err)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		t.Fatalf("output mode = %#o, want no group or other access", perm)
	}
}
