package transfer

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nealk/ers/internal/cipher"
	"github.com/nealk/ers/internal/efs"
)

// testTree is the set of files (relative "/"-separated path -> content)
// used to build a small directory tree for integration tests. It
// includes a nested subdirectory (and a sub-subdirectory) so recursive
// copy logic is exercised beyond a single level, plus an empty file.
var testTree = map[string]string{
	"a.txt":            "hello from a\n",
	"sub/b.txt":        "hello from b\n",
	"sub/subsub/c.txt": "hello from c\n",
	"empty.txt":        "",
}

// buildTree materializes testTree under root.
func buildTree(t *testing.T, root string) {
	t.Helper()
	for rel, content := range testTree {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", full, err)
		}
	}
}

// readTree walks root and returns a map of relative "/"-separated path
// to file content, for comparison against testTree.
func readTree(t *testing.T, root string) map[string]string {
	t.Helper()
	got := map[string]string{}
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		got[filepath.ToSlash(rel)] = string(data)
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	return got
}

func requireTreeEqual(t *testing.T, root string, want map[string]string) {
	t.Helper()
	got := readTree(t, root)
	if len(got) != len(want) {
		t.Fatalf("tree at %s has %d files, want %d (got=%v want=%v)", root, len(got), len(want), got, want)
	}
	for rel, wantContent := range want {
		gotContent, ok := got[rel]
		if !ok {
			t.Fatalf("tree at %s missing file %q", root, rel)
		}
		if gotContent != wantContent {
			t.Fatalf("tree at %s file %q = %q, want %q", root, rel, gotContent, wantContent)
		}
	}
}

func TestRunSingleFileLocal(t *testing.T) {
	root := t.TempDir()
	srcPath := filepath.Join(root, "file.txt")
	if err := os.WriteFile(srcPath, []byte("hello ers\n"), 0o644); err != nil {
		t.Fatalf("write source: %v", err)
	}
	dstPath := filepath.Join(root, "dst.txt")

	local := efs.NewLocal()
	err := Run(Endpoint{FS: local, Path: srcPath}, Endpoint{FS: local, Path: dstPath}, Config{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	got, err := os.ReadFile(dstPath)
	if err != nil {
		t.Fatalf("read dst: %v", err)
	}
	if string(got) != "hello ers\n" {
		t.Fatalf("dst content = %q, want %q", got, "hello ers\n")
	}
}

func TestRunSingleFileToDirDestination(t *testing.T) {
	root := t.TempDir()
	srcPath := filepath.Join(root, "file.txt")
	if err := os.WriteFile(srcPath, []byte("payload"), 0o644); err != nil {
		t.Fatalf("write source: %v", err)
	}
	dstDir := filepath.Join(root, "dstdir")
	if err := os.Mkdir(dstDir, 0o755); err != nil {
		t.Fatalf("mkdir dstdir: %v", err)
	}

	local := efs.NewLocal()
	err := Run(Endpoint{FS: local, Path: srcPath}, Endpoint{FS: local, Path: dstDir}, Config{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	got, err := os.ReadFile(filepath.Join(dstDir, "file.txt"))
	if err != nil {
		t.Fatalf("read dst: %v", err)
	}
	if string(got) != "payload" {
		t.Fatalf("dst content = %q, want %q", got, "payload")
	}
}

func TestRunDirectoryRequiresRecursiveFlag(t *testing.T) {
	root := t.TempDir()
	srcDir := filepath.Join(root, "src")
	buildTree(t, srcDir)
	dstDir := filepath.Join(root, "dst")

	local := efs.NewLocal()
	err := Run(Endpoint{FS: local, Path: srcDir}, Endpoint{FS: local, Path: dstDir}, Config{})
	if err == nil {
		t.Fatal("expected error copying a directory without Recursive, got nil")
	}
}

func TestRunRecursiveCopy(t *testing.T) {
	root := t.TempDir()
	srcDir := filepath.Join(root, "src")
	buildTree(t, srcDir)
	dstDir := filepath.Join(root, "dst")

	local := efs.NewLocal()
	err := Run(Endpoint{FS: local, Path: srcDir}, Endpoint{FS: local, Path: dstDir}, Config{Recursive: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	requireTreeEqual(t, dstDir, testTree)
}

func TestRunRecursiveCopyWithWorkers(t *testing.T) {
	root := t.TempDir()
	srcDir := filepath.Join(root, "src")
	buildTree(t, srcDir)
	dstDir := filepath.Join(root, "dst")

	local := efs.NewLocal()
	err := Run(Endpoint{FS: local, Path: srcDir}, Endpoint{FS: local, Path: dstDir}, Config{
		Recursive: true,
		Threads:   4,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	requireTreeEqual(t, dstDir, testTree)
}

func TestRunWorkersStartBeforeTraversalCompletes(t *testing.T) {
	root := t.TempDir()
	srcDir := filepath.Join(root, "src")
	if err := os.MkdirAll(filepath.Join(srcDir, "z-later"), 0o755); err != nil {
		t.Fatalf("mkdir source: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "a-first.txt"), []byte("first"), 0o600); err != nil {
		t.Fatalf("write first file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "z-later", "second.txt"), []byte("second"), 0o600); err != nil {
		t.Fatalf("write second file: %v", err)
	}

	releaseListing := make(chan struct{})
	defer func() {
		select {
		case <-releaseListing:
		default:
			close(releaseListing)
		}
	}()
	fsys := &blockingReadDirFS{
		blockPath: filepath.Join(srcDir, "z-later"),
		entered:   make(chan struct{}),
		release:   releaseListing,
	}
	out := &notifyingBuffer{written: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		done <- Run(Endpoint{FS: fsys, Path: srcDir}, Endpoint{FS: efs.NewLocal(), Path: filepath.Join(root, "dst")}, Config{
			Recursive: true,
			Threads:   2,
			Verbose:   true,
			Out:       out,
		})
	}()

	select {
	case <-fsys.entered:
	case <-time.After(time.Second):
		t.Fatal("recursive traversal did not reach the delayed directory")
	}
	select {
	case <-out.written:
		if !strings.Contains(out.String(), "a-first.txt") {
			t.Fatalf("verbose output = %q, want first file before traversal finishes", out.String())
		}
	case <-time.After(time.Second):
		t.Fatal("first file did not begin copying while a later directory listing was blocked")
	}

	close(releaseListing)
	if err := <-done; err != nil {
		t.Fatalf("Run: %v", err)
	}
}

type blockingReadDirFS struct {
	efs.Local
	blockPath string
	entered   chan struct{}
	release   <-chan struct{}
	once      sync.Once
}

func (f *blockingReadDirFS) ReadDir(path string) ([]efs.FileInfo, error) {
	if path == f.blockPath {
		f.once.Do(func() { close(f.entered) })
		<-f.release
	}
	return f.Local.ReadDir(path)
}

type notifyingBuffer struct {
	mu      sync.Mutex
	buffer  strings.Builder
	written chan struct{}
	once    sync.Once
}

func (b *notifyingBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n, err := b.buffer.Write(p)
	b.once.Do(func() { close(b.written) })
	return n, err
}

func (b *notifyingBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.String()
}

func TestRunOverwritesSameSizeTamperedFile(t *testing.T) {
	root := t.TempDir()
	srcPath := filepath.Join(root, "file.txt")
	original := []byte("original content")
	if err := os.WriteFile(srcPath, original, 0o644); err != nil {
		t.Fatalf("write source: %v", err)
	}
	dstPath := filepath.Join(root, "dst.txt")

	local := efs.NewLocal()
	if err := Run(Endpoint{FS: local, Path: srcPath}, Endpoint{FS: local, Path: dstPath}, Config{}); err != nil {
		t.Fatalf("first Run: %v", err)
	}

	// Tamper with the destination in place (same size as the original
	// so the size+mtime "identical" heuristic still matches), and
	// ensure its mtime is at or after the source's mtime.
	tampered := bytes.Repeat([]byte("X"), len(original))
	if err := os.WriteFile(dstPath, tampered, 0o644); err != nil {
		t.Fatalf("tamper dst: %v", err)
	}
	srcInfo, err := os.Stat(srcPath)
	if err != nil {
		t.Fatalf("stat src: %v", err)
	}
	future := srcInfo.ModTime().Add(time.Hour)
	if err := os.Chtimes(dstPath, future, future); err != nil {
		t.Fatalf("chtimes dst: %v", err)
	}

	if err := Run(Endpoint{FS: local, Path: srcPath}, Endpoint{FS: local, Path: dstPath}, Config{}); err != nil {
		t.Fatalf("second Run: %v", err)
	}

	got, err := os.ReadFile(dstPath)
	if err != nil {
		t.Fatalf("read dst: %v", err)
	}
	if !bytes.Equal(got, original) {
		t.Fatalf("dst was not overwritten after size+mtime matched; got %q, want source content %q", got, original)
	}
}

func TestRunEncryptDecryptRecursiveRoundTrip(t *testing.T) {
	root := t.TempDir()
	srcDir := filepath.Join(root, "src")
	buildTree(t, srcDir)
	encDir := filepath.Join(root, "enc")
	decDir := filepath.Join(root, "dec")

	local := efs.NewLocal()
	password := []byte("s3cret test password")

	err := Run(Endpoint{FS: local, Path: srcDir}, Endpoint{FS: local, Path: encDir}, Config{
		Recursive: true,
		Encrypt:   true,
		Suite:     cipher.AES256GCM,
		Password:  password,
	})
	if err != nil {
		t.Fatalf("encrypt Run: %v", err)
	}

	// Sanity check: encrypted files must not equal the plaintext and
	// must carry the ers container magic header.
	for rel, plaintext := range testTree {
		encPath := filepath.Join(encDir, filepath.FromSlash(rel))
		data, err := os.ReadFile(encPath)
		if err != nil {
			t.Fatalf("read encrypted %s: %v", encPath, err)
		}
		if string(data) == plaintext {
			t.Fatalf("encrypted file %s matches plaintext; encryption did not run", rel)
		}
		if len(data) < 4 || string(data[:4]) != cipher.Magic {
			t.Fatalf("encrypted file %s missing ers magic header", rel)
		}
	}

	err = Run(Endpoint{FS: local, Path: encDir}, Endpoint{FS: local, Path: decDir}, Config{
		Recursive: true,
		Decrypt:   true,
		Password:  password,
	})
	if err != nil {
		t.Fatalf("decrypt Run: %v", err)
	}

	requireTreeEqual(t, decDir, testTree)
}

func TestRunEncryptCompressDecryptRecursiveRoundTrip(t *testing.T) {
	root := t.TempDir()
	srcDir := filepath.Join(root, "src")
	buildTree(t, srcDir)
	encDir := filepath.Join(root, "enc")
	decDir := filepath.Join(root, "dec")

	local := efs.NewLocal()
	password := []byte("compressed test password")
	if err := Run(Endpoint{FS: local, Path: srcDir}, Endpoint{FS: local, Path: encDir}, Config{
		Recursive: true,
		Encrypt:   true,
		Compress:  true,
		Suite:     cipher.AES256GCM,
		Password:  password,
	}); err != nil {
		t.Fatalf("encrypt and compress Run: %v", err)
	}

	if err := Run(Endpoint{FS: local, Path: encDir}, Endpoint{FS: local, Path: decDir}, Config{
		Recursive: true,
		Decrypt:   true,
		// Compression is determined from the encrypted header, not this
		// option. Set it to prove decryption safely ignores it.
		Compress: true,
		Password: password,
	}); err != nil {
		t.Fatalf("decrypt Run: %v", err)
	}

	requireTreeEqual(t, decDir, testTree)
}

func TestRunEncryptNamesObfuscatesAndRestoresFileNames(t *testing.T) {
	root := t.TempDir()
	srcDir := filepath.Join(root, "src")
	buildTree(t, srcDir)
	encDir := filepath.Join(root, "enc")
	decDir := filepath.Join(root, "dec")

	local := efs.NewLocal()
	password := []byte("s3cret test password")

	err := Run(Endpoint{FS: local, Path: srcDir}, Endpoint{FS: local, Path: encDir}, Config{
		Recursive:    true,
		Encrypt:      true,
		EncryptNames: true,
		Suite:        cipher.AES256GCM,
		Password:     password,
	})
	if err != nil {
		t.Fatalf("encrypt Run: %v", err)
	}

	// None of the original file or directory names should appear at the
	// destination. The directory shape is preserved, but every component is
	// opaque.
	origNames := map[string]bool{}
	for rel := range testTree {
		origNames[filepath.Base(rel)] = true
	}
	origDirs := map[string]bool{"sub": true, "subsub": true}
	dirCount := 0
	fileCount := 0
	err = filepath.Walk(encDir, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == encDir {
			return nil
		}
		rel, err := filepath.Rel(encDir, path)
		if err != nil {
			return err
		}
		if info.IsDir() {
			dirCount++
			if origDirs[info.Name()] {
				t.Fatalf("destination directory %s still uses an original name; names were not obfuscated", rel)
			}
			return nil
		}
		if rel == nameArchiveMetadataFile {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if !bytes.HasPrefix(data, []byte(cipher.NameArchiveMagic)) {
				t.Fatalf("name archive metadata has invalid magic")
			}
			return nil
		}
		fileCount++
		if origNames[info.Name()] {
			t.Fatalf("destination file %s still uses an original base name; names were not obfuscated", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk encrypted dir: %v", err)
	}
	if fileCount != len(testTree) {
		t.Fatalf("got %d encrypted files, want %d", fileCount, len(testTree))
	}
	if dirCount != 2 {
		t.Fatalf("got %d encrypted directories, want 2", dirCount)
	}

	err = Run(Endpoint{FS: local, Path: encDir}, Endpoint{FS: local, Path: decDir}, Config{
		Recursive: true,
		Decrypt:   true,
		Password:  password,
	})
	if err != nil {
		t.Fatalf("decrypt Run: %v", err)
	}

	// Original names and directory structure must be fully restored.
	requireTreeEqual(t, decDir, testTree)
}

func TestRunSingleFileDecryptRestoresEmbeddedRelativePath(t *testing.T) {
	root := t.TempDir()
	srcDir := filepath.Join(root, "src")
	srcPath := filepath.Join(srcDir, "left", "report.txt")
	if err := os.MkdirAll(filepath.Dir(srcPath), 0o700); err != nil {
		t.Fatalf("mkdir source: %v", err)
	}
	if err := os.WriteFile(srcPath, []byte("report contents\n"), 0o600); err != nil {
		t.Fatalf("write source: %v", err)
	}

	encDir := filepath.Join(root, "enc")
	decPath := filepath.Join(root, "out.txt")
	password := []byte("single-file name restore password")
	local := efs.NewLocal()
	if err := Run(Endpoint{FS: local, Path: srcDir}, Endpoint{FS: local, Path: encDir}, Config{
		Recursive:    true,
		Encrypt:      true,
		EncryptNames: true,
		Suite:        cipher.AES256GCM,
		Password:     password,
	}); err != nil {
		t.Fatalf("encrypt Run: %v", err)
	}

	paths := encryptedDataPaths(t, encDir)
	if len(paths) != 1 {
		t.Fatalf("got %d encrypted data files, want 1", len(paths))
	}
	var encryptedRel string
	for rel := range paths {
		encryptedRel = rel
	}

	if err := Run(
		Endpoint{FS: local, Path: filepath.Join(encDir, filepath.FromSlash(encryptedRel))},
		Endpoint{FS: local, Path: decPath},
		Config{Decrypt: true, Password: password},
	); err != nil {
		t.Fatalf("single-file decrypt Run: %v", err)
	}

	restoredPath := filepath.Join(root, "left", "report.txt")
	got, err := os.ReadFile(restoredPath)
	if err != nil {
		t.Fatalf("read restored file: %v", err)
	}
	if string(got) != "report contents\n" {
		t.Fatalf("restored contents = %q, want %q", got, "report contents\n")
	}
	if _, err := os.Stat(decPath); !os.IsNotExist(err) {
		t.Fatalf("placeholder destination unexpectedly exists: %v", err)
	}
}

func TestRunEncryptNamesReusesStableNamesOnRepeatUpload(t *testing.T) {
	root := t.TempDir()
	srcDir := filepath.Join(root, "src")
	buildTree(t, srcDir)
	encDir := filepath.Join(root, "enc")
	decDir := filepath.Join(root, "dec")
	password := []byte("stable archive password")
	local := efs.NewLocal()
	opts := Config{
		Recursive:    true,
		Encrypt:      true,
		EncryptNames: true,
		Suite:        cipher.AES256GCM,
		Password:     password,
		Threads:      4,
	}

	if err := Run(Endpoint{FS: local, Path: srcDir}, Endpoint{FS: local, Path: encDir}, opts); err != nil {
		t.Fatalf("first encrypt Run: %v", err)
	}
	firstNames := encryptedDataPaths(t, encDir)

	updated := "updated content\n"
	if err := os.WriteFile(filepath.Join(srcDir, "a.txt"), []byte(updated), 0o600); err != nil {
		t.Fatalf("update source: %v", err)
	}
	if err := Run(Endpoint{FS: local, Path: srcDir}, Endpoint{FS: local, Path: encDir}, opts); err != nil {
		t.Fatalf("second encrypt Run: %v", err)
	}
	secondNames := encryptedDataPaths(t, encDir)
	if len(secondNames) != len(firstNames) {
		t.Fatalf("second upload has %d data files, first had %d", len(secondNames), len(firstNames))
	}
	for name := range firstNames {
		if !secondNames[name] {
			t.Fatalf("stable encrypted name %q was replaced by a different name", name)
		}
	}

	if err := Run(Endpoint{FS: local, Path: encDir}, Endpoint{FS: local, Path: decDir}, Config{
		Recursive: true,
		Decrypt:   true,
		Password:  password,
		Threads:   4,
	}); err != nil {
		t.Fatalf("decrypt Run: %v", err)
	}
	want := make(map[string]string, len(testTree))
	for path, content := range testTree {
		want[path] = content
	}
	want["a.txt"] = updated
	requireTreeEqual(t, decDir, want)
}

func TestJoinSlashRelativeUsesDestinationFSSeparator(t *testing.T) {
	got := joinSlashRelative(efs.NewSFTP(nil), "/archive", "opaque-dir/opaque-file")
	if got != "/archive/opaque-dir/opaque-file" {
		t.Fatalf("SFTP path = %q, want slash-separated path", got)
	}
}

func TestRunEncryptNamesUsesFullRelativePath(t *testing.T) {
	root := t.TempDir()
	srcDir := filepath.Join(root, "src")
	for _, rel := range []string{"left/same.txt", "right/same.txt"} {
		full := filepath.Join(srcDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(full, []byte(rel), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
	}
	encDir := filepath.Join(root, "enc")
	if err := Run(Endpoint{FS: efs.NewLocal(), Path: srcDir}, Endpoint{FS: efs.NewLocal(), Path: encDir}, Config{
		Recursive:    true,
		Encrypt:      true,
		EncryptNames: true,
		Suite:        cipher.AES256GCM,
		Password:     []byte("full path password"),
	}); err != nil {
		t.Fatalf("encrypt Run: %v", err)
	}
	var opaqueDirs []string
	err := filepath.Walk(encDir, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path != encDir && info.IsDir() {
			opaqueDirs = append(opaqueDirs, path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk encrypted directories: %v", err)
	}
	if len(opaqueDirs) != 2 {
		t.Fatalf("got %d encrypted directories, want 2", len(opaqueDirs))
	}
	left := onlyDataFileName(t, opaqueDirs[0])
	right := onlyDataFileName(t, opaqueDirs[1])
	if left == right {
		t.Fatalf("equal basenames in different paths mapped to the same opaque name %q", left)
	}
}

func TestRunEncryptNamesRefusesNonEmptyUnmarkedDestination(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "source.txt")
	if err := os.WriteFile(src, []byte("new"), 0o600); err != nil {
		t.Fatalf("write source: %v", err)
	}
	dst := filepath.Join(root, "destination")
	if err := os.Mkdir(dst, 0o700); err != nil {
		t.Fatalf("mkdir destination: %v", err)
	}
	legacy := filepath.Join(dst, "0123456789abcdef0123456789abcdef")
	if err := os.WriteFile(legacy, []byte("old container"), 0o600); err != nil {
		t.Fatalf("write legacy placeholder: %v", err)
	}

	err := Run(Endpoint{FS: efs.NewLocal(), Path: src}, Endpoint{FS: efs.NewLocal(), Path: dst}, Config{
		Encrypt:      true,
		EncryptNames: true,
		Suite:        cipher.AES256GCM,
		Password:     []byte("password"),
	})
	if err == nil || !strings.Contains(err.Error(), "non-empty unmarked destination") {
		t.Fatalf("Run error = %v, want safe legacy-destination refusal", err)
	}
	if _, err := os.Stat(filepath.Join(dst, nameArchiveMetadataFile)); !os.IsNotExist(err) {
		t.Fatalf("refused destination unexpectedly gained metadata: %v", err)
	}
}

func encryptedDataPaths(t *testing.T, root string) map[string]bool {
	t.Helper()
	paths := map[string]bool{}
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || path == filepath.Join(root, nameArchiveMetadataFile) {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		paths[filepath.ToSlash(rel)] = true
		return nil
	})
	if err != nil {
		t.Fatalf("walk encrypted archive: %v", err)
	}
	return paths
}

func onlyDataFileName(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read directory: %v", err)
	}
	if len(entries) != 1 || entries[0].IsDir() {
		t.Fatalf("directory %s entries = %v, want one file", dir, entries)
	}
	return entries[0].Name()
}

func TestRunDecryptWrongPasswordFails(t *testing.T) {
	root := t.TempDir()
	srcPath := filepath.Join(root, "file.txt")
	if err := os.WriteFile(srcPath, []byte("secret payload"), 0o644); err != nil {
		t.Fatalf("write source: %v", err)
	}
	encPath := filepath.Join(root, "file.enc")
	decPath := filepath.Join(root, "file.dec")

	local := efs.NewLocal()
	err := Run(Endpoint{FS: local, Path: srcPath}, Endpoint{FS: local, Path: encPath}, Config{
		Encrypt:  true,
		Suite:    cipher.AES256GCM,
		Password: []byte("right-password"),
	})
	if err != nil {
		t.Fatalf("encrypt Run: %v", err)
	}

	err = Run(Endpoint{FS: local, Path: encPath}, Endpoint{FS: local, Path: decPath}, Config{
		Decrypt:  true,
		Password: []byte("wrong-password"),
	})
	if err == nil {
		t.Fatal("expected decrypt with wrong password to fail, got nil")
	}
}

func TestRunDecryptFailurePreservesExistingDestination(t *testing.T) {
	root := t.TempDir()
	srcPath := filepath.Join(root, "source.enc")
	dstPath := filepath.Join(root, "destination.txt")

	var encrypted bytes.Buffer
	if err := cipher.Encrypt(&encrypted, bytes.NewReader([]byte("secret payload")), cipher.AES256GCM, []byte("pw"), "", false); err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	tampered := encrypted.Bytes()
	tampered[len(tampered)-1] ^= 1
	if err := os.WriteFile(srcPath, tampered, 0o600); err != nil {
		t.Fatalf("write encrypted source: %v", err)
	}
	if err := os.WriteFile(dstPath, []byte("keep this content"), 0o600); err != nil {
		t.Fatalf("write destination: %v", err)
	}

	local := efs.NewLocal()
	err := Run(Endpoint{FS: local, Path: srcPath}, Endpoint{FS: local, Path: dstPath}, Config{
		Decrypt:  true,
		Password: []byte("pw"),
	})
	if err == nil {
		t.Fatal("expected tampered decrypt to fail")
	}

	got, err := os.ReadFile(dstPath)
	if err != nil {
		t.Fatalf("read preserved destination: %v", err)
	}
	if string(got) != "keep this content" {
		t.Fatalf("destination = %q, want preserved content", got)
	}
}

func TestRunRejectsUnsafeEmbeddedName(t *testing.T) {
	root := t.TempDir()
	srcPath := filepath.Join(root, "source.enc")
	dstPath := filepath.Join(root, "output", "ignored-name")
	escapedPath := filepath.Join(root, "outside.txt")

	var encrypted bytes.Buffer
	if err := cipher.Encrypt(&encrypted, bytes.NewReader([]byte("secret payload")), cipher.AES256GCM, []byte("pw"), "../outside.txt", false); err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if err := os.WriteFile(srcPath, encrypted.Bytes(), 0o600); err != nil {
		t.Fatalf("write encrypted source: %v", err)
	}

	local := efs.NewLocal()
	err := Run(Endpoint{FS: local, Path: srcPath}, Endpoint{FS: local, Path: dstPath}, Config{
		Decrypt:  true,
		Password: []byte("pw"),
	})
	if err == nil {
		t.Fatal("expected unsafe embedded name to fail")
	}
	if _, err := os.Stat(escapedPath); !os.IsNotExist(err) {
		t.Fatalf("unsafe name wrote outside destination: %v", err)
	}
}

func TestSafePathComponent(t *testing.T) {
	for _, name := range []string{"", ".", "..", "../file", "a/b", `a\\b`, "/absolute", "name\x00suffix"} {
		if safePathComponent(name) {
			t.Errorf("safePathComponent(%q) = true, want false", name)
		}
	}
	if !safePathComponent("report.txt") {
		t.Fatal("safePathComponent(valid name) = false, want true")
	}
}

func TestRunRejectsSymlinkSourceAndDestination(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires privileges on some Windows systems")
	}

	root := t.TempDir()
	targetPath := filepath.Join(root, "target.txt")
	if err := os.WriteFile(targetPath, []byte("target"), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	sourceLink := filepath.Join(root, "source-link")
	if err := os.Symlink(targetPath, sourceLink); err != nil {
		t.Fatalf("create source symlink: %v", err)
	}

	local := efs.NewLocal()
	var warnings bytes.Buffer
	if err := Run(Endpoint{FS: local, Path: sourceLink}, Endpoint{FS: local, Path: filepath.Join(root, "output.txt")}, Config{Out: &warnings}); err != nil {
		t.Fatalf("symlink source should be skipped by default: %v", err)
	}
	if !strings.Contains(warnings.String(), "warning: skipping symlink") {
		t.Fatalf("missing symlink warning: %q", warnings.String())
	}
	if _, err := os.Stat(filepath.Join(root, "output.txt")); !os.IsNotExist(err) {
		t.Fatalf("skipped symlink unexpectedly produced output: %v", err)
	}

	destinationLink := filepath.Join(root, "destination-link")
	if err := os.Symlink(targetPath, destinationLink); err != nil {
		t.Fatalf("create destination symlink: %v", err)
	}
	if err := Run(Endpoint{FS: local, Path: targetPath}, Endpoint{FS: local, Path: destinationLink}, Config{}); err == nil {
		t.Fatal("expected symlink destination to be rejected")
	}
	got, err := os.ReadFile(targetPath)
	if err != nil {
		t.Fatalf("read target: %v", err)
	}
	if string(got) != "target" {
		t.Fatalf("destination symlink modified target: %q", got)
	}

	followed := filepath.Join(root, "followed.txt")
	if err := Run(Endpoint{FS: local, Path: sourceLink}, Endpoint{FS: local, Path: followed}, Config{FollowSymlinks: true}); err != nil {
		t.Fatalf("follow symlinks: %v", err)
	}
	if data, err := os.ReadFile(followed); err != nil || string(data) != "target" {
		t.Fatalf("followed symlink output = %q, err=%v", data, err)
	}
}

func TestRunCreatesRestrictiveOutputPermissions(t *testing.T) {
	root := t.TempDir()
	srcPath := filepath.Join(root, "source.txt")
	dstPath := filepath.Join(root, "destination.txt")
	if err := os.WriteFile(srcPath, []byte("payload"), 0o600); err != nil {
		t.Fatalf("write source: %v", err)
	}

	local := efs.NewLocal()
	if err := Run(Endpoint{FS: local, Path: srcPath}, Endpoint{FS: local, Path: dstPath}, Config{}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	info, err := os.Stat(dstPath)
	if err != nil {
		t.Fatalf("stat destination: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("destination permissions = %o, want 600", info.Mode().Perm())
	}
}
