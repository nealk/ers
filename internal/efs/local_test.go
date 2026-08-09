package efs

import (
	"os"
	"path/filepath"
	"testing"
)

func mustMkdir(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
}

// Creating output must not follow a symlink that leaves the confinement
// root, even when the caller hands it an in-tree path.
func TestConfinedCreateTempCannotEscape(t *testing.T) {
	root := t.TempDir()
	dst := filepath.Join(root, "dst")
	outside := filepath.Join(root, "outside")
	mustMkdir(t, dst)
	mustMkdir(t, outside)

	confined, release, err := NewLocal().Confine(dst)
	if err != nil {
		t.Fatalf("Confine: %v", err)
	}
	defer release()

	// Planted after confinement, mimicking a symlink that appears while a
	// recursive copy is already running.
	if err := os.Symlink(outside, filepath.Join(dst, "sub")); err != nil {
		t.Skip("symlinks unsupported on this platform:", err)
	}

	w, path, err := confined.CreateTemp(filepath.Join(dst, "sub"))
	if err == nil {
		w.Close()
		t.Fatalf("CreateTemp escaped the root, creating %s", path)
	}
	t.Logf("CreateTemp refused: %v", err)

	entries, err := os.ReadDir(outside)
	if err != nil {
		t.Fatalf("read outside dir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("created %d entries outside the root", len(entries))
	}
}

// Paths that resolve outside the root are rejected outright, whether they
// arrive as traversal or as absolute paths.
func TestConfinedOperationsRejectOutOfTreePaths(t *testing.T) {
	root := t.TempDir()
	dst := filepath.Join(root, "dst")
	outside := filepath.Join(root, "outside")
	mustMkdir(t, dst)
	mustMkdir(t, outside)
	victim := filepath.Join(outside, "victim.txt")
	if err := os.WriteFile(victim, []byte("original"), 0o600); err != nil {
		t.Fatalf("write victim: %v", err)
	}

	confined, release, err := NewLocal().Confine(dst)
	if err != nil {
		t.Fatalf("Confine: %v", err)
	}
	defer release()

	for _, tc := range []struct {
		desc string
		op   func() error
	}{
		{"remove via traversal", func() error { return confined.Remove(filepath.Join(dst, "..", "outside", "victim.txt")) }},
		{"remove via absolute path", func() error { return confined.Remove(victim) }},
		{"chmod via absolute path", func() error { return confined.Chmod(victim, 0o777) }},
		{"mkdir via traversal", func() error { return confined.MkdirAll(filepath.Join(dst, "..", "outside", "new")) }},
	} {
		if err := tc.op(); err == nil {
			t.Errorf("%s: accepted, want rejection", tc.desc)
		}
	}

	if got, err := os.ReadFile(victim); err != nil || string(got) != "original" {
		t.Fatalf("victim file was disturbed: contents=%q err=%v", got, err)
	}
	if info, err := os.Stat(victim); err == nil && info.Mode().Perm() != 0o600 {
		t.Fatalf("victim mode changed to %#o", info.Mode().Perm())
	}
}

// An unconfined Local is still usable for reading sources.
func TestUnconfinedLocalStillWorks(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "file.txt")
	if err := os.WriteFile(path, []byte("payload"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	local := NewLocal()
	info, err := local.Lstat(path)
	if err != nil {
		t.Fatalf("Lstat: %v", err)
	}
	if info.IsDir || info.IsSymlink || info.Size != 7 {
		t.Fatalf("unexpected FileInfo: %+v", info)
	}
	f, err := local.Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	f.Close()
}
