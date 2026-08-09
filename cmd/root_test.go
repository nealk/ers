package cmd

import (
	"os"
	"path/filepath"
	"testing"
)

func runCLI(t *testing.T, args ...string) error {
	t.Helper()
	c := newRootCmd()
	c.SetArgs(args)
	c.SetOut(os.Stdout)
	c.SetErr(os.Stdout)
	return c.Execute()
}

func TestCLILocalFileCopy(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "file.txt")
	if err := os.WriteFile(src, []byte("cli test payload"), 0o644); err != nil {
		t.Fatalf("write source: %v", err)
	}
	dst := filepath.Join(root, "dst.txt")

	if err := runCLI(t, src, dst); err != nil {
		t.Fatalf("ers %s %s: %v", src, dst, err)
	}

	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("read dst: %v", err)
	}
	if string(got) != "cli test payload" {
		t.Fatalf("dst content = %q, want %q", got, "cli test payload")
	}
}

func TestCLILocalRecursiveCopy(t *testing.T) {
	root := t.TempDir()
	srcDir := filepath.Join(root, "src")
	files := map[string]string{
		"a.txt":     "aaa",
		"sub/b.txt": "bbb",
	}
	for rel, content := range files {
		full := filepath.Join(srcDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", full, err)
		}
	}
	dstDir := filepath.Join(root, "dst")

	if err := runCLI(t, "-r", srcDir, dstDir); err != nil {
		t.Fatalf("ers -r %s %s: %v", srcDir, dstDir, err)
	}

	for rel, want := range files {
		got, err := os.ReadFile(filepath.Join(dstDir, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("read dst %s: %v", rel, err)
		}
		if string(got) != want {
			t.Fatalf("dst %s = %q, want %q", rel, got, want)
		}
	}
}

func TestCLIDirectoryWithoutRecursiveFails(t *testing.T) {
	root := t.TempDir()
	srcDir := filepath.Join(root, "src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	dstDir := filepath.Join(root, "dst")

	if err := runCLI(t, srcDir, dstDir); err == nil {
		t.Fatal("expected error copying directory without -r, got nil")
	}
}

func TestCLIEncryptAndDecryptTogetherRejected(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "file.txt")
	if err := os.WriteFile(src, []byte("x"), 0o644); err != nil {
		t.Fatalf("write source: %v", err)
	}
	dst := filepath.Join(root, "dst.txt")

	err := runCLI(t, src, dst, "--encrypt", "--decrypt")
	if err == nil {
		t.Fatal("expected error using --encrypt and --decrypt together, got nil")
	}
}

func TestCLICompressWithoutEncryptRejected(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "file.txt")
	if err := os.WriteFile(src, []byte("x"), 0o644); err != nil {
		t.Fatalf("write source: %v", err)
	}

	if err := runCLI(t, "--compress", src, filepath.Join(root, "dst.txt")); err == nil {
		t.Fatal("expected --compress without --encrypt to be rejected")
	}
}

func TestCLIRemoteToRemoteRejected(t *testing.T) {
	err := runCLI(t, "user@host1:/a", "user@host2:/b")
	if err == nil {
		t.Fatal("expected error for remote-to-remote copy, got nil")
	}
}

func TestCLIUnknownCypherRejected(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "file.txt")
	if err := os.WriteFile(src, []byte("x"), 0o644); err != nil {
		t.Fatalf("write source: %v", err)
	}
	dst := filepath.Join(root, "dst.txt")

	err := runCLI(t, src, dst, "--encrypt", "--cypher", "not-a-real-cipher")
	if err == nil {
		t.Fatal("expected error for unknown cipher, got nil")
	}
}

func TestCLIInvalidThreadsRejected(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "file.txt")
	if err := os.WriteFile(src, []byte("x"), 0o644); err != nil {
		t.Fatalf("write source: %v", err)
	}

	err := runCLI(t, "--threads", "0", src, filepath.Join(root, "dst.txt"))
	if err == nil {
		t.Fatal("expected error for --threads=0")
	}
}
