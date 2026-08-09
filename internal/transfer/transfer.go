// Package transfer implements the core file/directory copy engine used
// by ers, including optional client-side encryption/decryption and
// recursive directory copies.
package transfer

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"

	"github.com/nealk/ers/internal/cipher"
	"github.com/nealk/ers/internal/efs"
)

// Endpoint pairs a filesystem implementation with a root path on it.
type Endpoint struct {
	FS   efs.FS
	Path string
}

// Options controls how files are copied.
type Options struct {
	Recursive bool
	Encrypt   bool
	Decrypt   bool
	// Compress gzip-compresses plaintext before encryption. It is ignored
	// during decryption because the encrypted container records whether
	// decompression is needed.
	Compress bool
	Suite    cipher.Suite
	Password []byte
	// AllowLegacy permits decrypting ERS1 containers, which predate the
	// key commitment that stops a container from decrypting to different
	// plaintexts under different passwords.
	AllowLegacy bool

	// EncryptNames, when used with Encrypt, stores each file under a
	// random name at the destination and embeds the original base
	// name (encrypted) in the container instead. Decrypt automatically
	// restores the original name for any file that has one embedded,
	// regardless of whether this flag is set.
	EncryptNames bool
	// Threads is the maximum number of independent files copied at once during
	// recursive transfers. Values less than one are treated as one.
	Threads int

	Verbose bool
	Out     io.Writer
}

// Run copies src to dst according to opts.
func Run(src, dst Endpoint, opts Options) error {
	if opts.Out == nil {
		opts.Out = os.Stdout
	}
	opts.Threads = effectiveThreads(opts.Threads)
	if opts.Threads > 1 {
		opts.Out = &synchronizedWriter{writer: opts.Out}
	}

	srcInfo, err := src.FS.Lstat(src.Path)
	if err != nil {
		return fmt.Errorf("stat source %q: %w", src.Path, err)
	}
	if srcInfo.IsSymlink {
		return fmt.Errorf("source %q is a symlink; refusing to follow symlinks", src.Path)
	}

	if srcInfo.IsDir {
		if !opts.Recursive {
			return fmt.Errorf("%q is a directory; use -r to copy directories", src.Path)
		}
		if dstInfo, err := dst.FS.Lstat(dst.Path); err == nil && dstInfo.IsSymlink {
			return fmt.Errorf("destination %q is a symlink; refusing to follow symlinks", dst.Path)
		}
		// Anchor the destination before walking. Everything the copy creates
		// below this point is confined to the tree the user named, so a
		// symlink appearing inside it mid-copy cannot redirect a write out.
		dstFS, release, err := dst.FS.Confine(dst.Path)
		if err != nil {
			return fmt.Errorf("prepare destination %q: %w", dst.Path, err)
		}
		defer release()
		return copyDir(src, Endpoint{FS: dstFS, Path: dst.Path}, opts)
	}

	dstPath := dst.Path
	if dstInfo, err := dst.FS.Lstat(dst.Path); err == nil && dstInfo.IsSymlink {
		return fmt.Errorf("destination %q is a symlink; refusing to follow symlinks", dst.Path)
	} else if err == nil && dstInfo.IsDir {
		dstPath = dst.FS.Join(dst.Path, src.FS.Base(src.Path))
	}
	dstFS, release, err := dst.FS.Confine(dst.FS.Dir(dstPath))
	if err != nil {
		return fmt.Errorf("prepare destination %q: %w", dst.FS.Dir(dstPath), err)
	}
	defer release()
	return copyFile(src.FS, src.Path, dstFS, dstPath, opts)
}

// copyDir recreates the source directory tree at dst and copies its files
// through a bounded worker pool. Directory creation stays in the walker's
// goroutine, while independent file copies may run concurrently. A walk or
// worker error stops new work and is returned after every worker exits.
// Run has already rejected a symlinked destination root and confined dst
// to it, so dst.Path is known good here.
func copyDir(src, dst Endpoint, opts Options) error {
	if err := dst.FS.MkdirAll(dst.Path); err != nil {
		return fmt.Errorf("create destination directory %q: %w", dst.Path, err)
	}
	workers := startFileWorkers(opts.Threads, src.FS, dst.FS, opts)
	walkErr := walk(src.FS, src.Path, "", workers.stop, func(relPath string, info efs.FileInfo) error {
		dstPath := dst.FS.Join(dst.Path, relPath)
		if info.IsDir {
			return dst.FS.MkdirAll(dstPath)
		}
		return workers.submit(fileJob{
			srcPath: src.FS.Join(src.Path, relPath),
			dstPath: dstPath,
		})
	})
	if walkErr != nil && !errors.Is(walkErr, errFileWorkStopped) {
		workers.fail(walkErr)
	}
	return workers.wait()
}

type fileJob struct {
	srcPath string
	dstPath string
}

var errFileWorkStopped = errors.New("file transfer stopped")

// fileWorkers coordinates concurrent file copies. submit blocks until a job
// is accepted or stop is closed; fail records only the first error and closes
// stop, causing both workers and the directory walk to stop promptly.
type fileWorkers struct {
	work     chan fileJob
	stop     chan struct{}
	workers  sync.WaitGroup
	firstErr error
	failOnce sync.Once
}

// startFileWorkers starts threadCount workers that copy submitted jobs. The
// returned pool must be finalized with wait, which closes its work queue and
// waits for all workers before returning the first transfer error.
func startFileWorkers(threadCount int, srcFS, dstFS efs.FS, opts Options) *fileWorkers {
	workers := &fileWorkers{
		work: make(chan fileJob),
		stop: make(chan struct{}),
	}
	for range threadCount {
		workers.workers.Add(1)
		go func() {
			defer workers.workers.Done()
			for {
				select {
				case <-workers.stop:
					return
				case job, ok := <-workers.work:
					if !ok {
						return
					}
					if err := copyFile(srcFS, job.srcPath, dstFS, job.dstPath, opts); err != nil {
						workers.fail(err)
						return
					}
				}
			}
		}()
	}
	return workers
}

func (w *fileWorkers) submit(job fileJob) error {
	select {
	case w.work <- job:
		return nil
	case <-w.stop:
		return errFileWorkStopped
	}
}

func (w *fileWorkers) fail(err error) {
	w.failOnce.Do(func() {
		w.firstErr = err
		close(w.stop)
	})
}

func (w *fileWorkers) wait() error {
	close(w.work)
	w.workers.Wait()
	return w.firstErr
}

func effectiveThreads(threads int) int {
	if threads < 1 {
		return 1
	}
	return threads
}

type synchronizedWriter struct {
	mu     sync.Mutex
	writer io.Writer
}

func (w *synchronizedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.writer.Write(p)
}

// walk visits every file and directory under root (relative path ""
// is root itself), calling fn with a path relative to root, using
// "/"-separated relative paths regardless of the underlying FS.
func walk(fsys efs.FS, root, rel string, stop <-chan struct{}, fn func(relPath string, info efs.FileInfo) error) error {
	select {
	case <-stop:
		return errFileWorkStopped
	default:
	}

	full := root
	if rel != "" {
		full = fsys.Join(root, rel)
	}
	entries, err := fsys.ReadDir(full)
	if err != nil {
		return fmt.Errorf("read directory %q: %w", full, err)
	}
	for _, e := range entries {
		select {
		case <-stop:
			return errFileWorkStopped
		default:
		}
		if !safePathComponent(e.Name) {
			return fmt.Errorf("unsafe directory entry name %q", e.Name)
		}
		if e.IsSymlink {
			return fmt.Errorf("refusing to follow symlink %q", fsys.Join(full, e.Name))
		}
		childRel := e.Name
		if rel != "" {
			childRel = rel + "/" + e.Name
		}
		if e.IsDir {
			if err := fn(childRel, e); err != nil {
				return err
			}
			if err := walk(fsys, root, childRel, stop, fn); err != nil {
				return err
			}
			continue
		}
		if err := fn(childRel, e); err != nil {
			return err
		}
	}
	return nil
}

// copyFile atomically copies one regular file, optionally transforming its
// contents. Output is written to a restricted temporary file and renamed only
// after the transform succeeds. EncryptNames replaces the destination base
// name with a random name and embeds the original name in the ciphertext;
// decryption restores a validated embedded name before the final rename.
func copyFile(srcFS efs.FS, srcPath string, dstFS efs.FS, dstPath string, opts Options) error {
	if srcInfo, err := srcFS.Lstat(srcPath); err != nil {
		return fmt.Errorf("stat source %q: %w", srcPath, err)
	} else if srcInfo.IsSymlink {
		return fmt.Errorf("source %q is a symlink; refusing to follow symlinks", srcPath)
	}

	embedName := ""
	if opts.Encrypt && opts.EncryptNames {
		embedName = srcFS.Base(srcPath)
		randomName, err := randomFileName()
		if err != nil {
			return fmt.Errorf("generate random name for %q: %w", srcPath, err)
		}
		dstPath = dstFS.Join(dstFS.Dir(dstPath), randomName)
	}

	finalPath := dstPath

	if opts.Verbose {
		fmt.Fprintf(opts.Out, "%s -> %s\n", srcPath, finalPath)
	}

	src, err := srcFS.Open(srcPath)
	if err != nil {
		return fmt.Errorf("open %q: %w", srcPath, err)
	}
	defer src.Close()

	dst, tempPath, err := dstFS.CreateTemp(dstFS.Dir(finalPath))
	if err != nil {
		return fmt.Errorf("create temporary output for %q: %w", finalPath, err)
	}

	recoveredName, err := transferContents(dst, src, opts, embedName)
	if err != nil {
		_ = dst.Close()
		_ = dstFS.Remove(tempPath)
		return fmt.Errorf("copy %q to %q: %w", srcPath, finalPath, err)
	}
	if err := dst.Close(); err != nil {
		_ = dstFS.Remove(tempPath)
		return fmt.Errorf("finalize %q: %w", finalPath, err)
	}
	if err := dstFS.Chmod(tempPath, 0o600); err != nil {
		_ = dstFS.Remove(tempPath)
		return fmt.Errorf("restrict permissions for %q: %w", finalPath, err)
	}

	if recoveredName != "" {
		if !safePathComponent(recoveredName) {
			_ = dstFS.Remove(tempPath)
			return fmt.Errorf("refusing unsafe embedded file name %q", recoveredName)
		}
		finalPath = dstFS.Join(dstFS.Dir(finalPath), recoveredName)
	}
	if err := dstFS.Rename(tempPath, finalPath); err != nil {
		_ = dstFS.Remove(tempPath)
		return fmt.Errorf("finalize output %q: %w", finalPath, err)
	}
	if recoveredName != "" && opts.Verbose {
		fmt.Fprintf(opts.Out, "  restored name -> %s\n", finalPath)
	}
	return nil
}

// safePathComponent reports whether name is safe to use as one output path
// component. It rejects empty, traversal, absolute, separator-containing, and
// platform-volume names recovered from untrusted encrypted metadata.
func safePathComponent(name string) bool {
	return name != "" && name != "." && name != ".." &&
		!strings.ContainsAny(name, "/\\\x00") &&
		!filepath.IsAbs(name) && !path.IsAbs(name) && filepath.VolumeName(name) == ""
}

// transferContents copies (optionally encrypting/decrypting) src into
// dst. embedName, when non-empty, is embedded in the ciphertext during
// encryption. The returned name is the original file name recovered
// during decryption, if the container had one embedded ("" otherwise).
func transferContents(dst io.Writer, src io.Reader, opts Options, embedName string) (string, error) {
	switch {
	case opts.Encrypt:
		return "", cipher.Encrypt(dst, src, opts.Suite, opts.Password, embedName, opts.Compress)
	case opts.Decrypt:
		return cipher.Decrypt(dst, src, opts.Password, cipher.DecryptOptions{AllowLegacy: opts.AllowLegacy})
	default:
		_, err := io.Copy(dst, src)
		return "", err
	}
}

// randomFileName returns a random, opaque destination file name (no
// extension or other metadata) suitable for storing a file whose real
// name is being hidden via EncryptNames.
func randomFileName() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
