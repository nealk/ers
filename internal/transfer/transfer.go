// Package transfer implements the core file/directory copy engine used
// by ers, including optional client-side encryption/decryption and
// recursive directory copies.
package transfer

import (
	"bytes"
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

// Config controls how files are copied. It is read-only after it is
// handed to Run: the copy engine keeps its own per-transfer state
// (warnings, name-hiding keys) in a separate transferState so the public
// configuration never carries mutable internals.
type Config struct {
	Recursive      bool
	FollowSymlinks bool
	Encrypt        bool
	Decrypt        bool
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

	// EncryptNames, when used with Encrypt, stores each file under a stable
	// keyed hash of its archive-relative path and embeds the original relative
	// path (encrypted) in the container. Decrypt automatically restores the
	// original path for any file that has one embedded.
	EncryptNames bool
	// Threads is the maximum number of independent files copied at once during
	// recursive transfers. Values less than one are treated as one.
	Threads int

	Verbose bool
	Out     io.Writer
}

// transferState carries the per-transfer runtime state shared between the
// recursive copy's walker and its worker goroutines. It is created once in
// Run and fully populated before any worker starts; after that its fields
// are only read. The warning collector guards its own slice with a mutex,
// so concurrent adds from workers are safe.
type transferState struct {
	warnings     *warningCollector
	nameKey      []byte
	restoreNames bool
	restoreRoot  string
}

// Run copies src to dst according to cfg.
func Run(src, dst Endpoint, cfg Config) error {
	if cfg.Out == nil {
		cfg.Out = os.Stdout
	}
	cfg.Threads = effectiveThreads(cfg.Threads)
	if cfg.Threads > 1 {
		cfg.Out = &synchronizedWriter{writer: cfg.Out}
	}

	state := &transferState{warnings: &warningCollector{}}

	srcInfo, err := src.FS.Lstat(src.Path)
	if err != nil {
		return fmt.Errorf("stat source %q: %w", src.Path, err)
	}
	if srcInfo.IsSymlink {
		if !cfg.FollowSymlinks {
			state.warnings.add(fmt.Sprintf("skipping symlink %q", src.Path))
			state.warnings.print(cfg.Out)
			return nil
		}
		srcInfo, err = src.FS.Stat(src.Path)
		if err != nil {
			return fmt.Errorf("follow source symlink %q: %w", src.Path, err)
		}
	}

	if srcInfo.IsDir {
		if !cfg.Recursive {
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
		err = copyDir(src, Endpoint{FS: dstFS, Path: dst.Path}, cfg, state)
		state.warnings.print(cfg.Out)
		return err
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
	if cfg.Decrypt {
		// A single file may have come from a name-obfuscated tree, so its
		// embedded name can be a relative path rather than just a basename.
		// Restore it below the destination's parent, just as recursive
		// decryption restores paths below its destination root.
		state.restoreNames = true
		state.restoreRoot = dst.FS.Dir(dstPath)
	}
	if cfg.Encrypt && cfg.EncryptNames {
		nameKey, err := prepareNameArchive(dstFS, dst.FS.Dir(dstPath), cfg.Password)
		if err != nil {
			return err
		}
		defer clear(nameKey)
		state.nameKey = nameKey
	}
	err = copyFile(src.FS, src.Path, dstFS, dstPath, src.FS.Base(src.Path), cfg, state)
	state.warnings.print(cfg.Out)
	return err
}

const nameArchiveMetadataFile = ".ers-archive"

// prepareNameArchive loads the stable namespace for an existing name-hiding
// archive or creates it for an empty destination. Refusing a non-empty
// unmarked destination is intentional: older ers versions used a fresh random
// name on every upload, and silently adding a namespace marker there would
// preserve the duplicate/stale-restore problem this format prevents.
func prepareNameArchive(fsys efs.FS, root string, password []byte) ([]byte, error) {
	metadataPath := fsys.Join(root, nameArchiveMetadataFile)
	if _, err := fsys.Lstat(metadataPath); err == nil {
		return readNameArchiveKey(fsys, metadataPath, password)
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("inspect name archive metadata %q: %w", metadataPath, err)
	}

	entries, err := fsys.ReadDir(root)
	if err != nil {
		return nil, fmt.Errorf("inspect name archive destination %q: %w", root, err)
	}
	if len(entries) != 0 {
		// Another process may have won the marker-creation race after our first
		// Lstat. Reuse its namespace if so; otherwise fail closed.
		if _, statErr := fsys.Lstat(metadataPath); statErr == nil {
			return readNameArchiveKey(fsys, metadataPath, password)
		}
		return nil, fmt.Errorf("cannot use --encrypt-names with non-empty unmarked destination %q; use a fresh destination (legacy random-name archives must be decrypted and re-uploaded)", root)
	}

	metadata, nameKey, err := cipher.NewNameArchive(password)
	if err != nil {
		return nil, fmt.Errorf("create name archive metadata: %w", err)
	}
	w, err := fsys.CreateExclusive(metadataPath)
	if err != nil {
		clear(nameKey)
		// CreateExclusive makes concurrent initialization safe: the loser
		// opens and validates the namespace established by the winner.
		if _, statErr := fsys.Lstat(metadataPath); statErr == nil {
			return readNameArchiveKey(fsys, metadataPath, password)
		}
		return nil, fmt.Errorf("create name archive metadata %q: %w", metadataPath, err)
	}
	_, writeErr := io.Copy(w, bytes.NewReader(metadata))
	closeErr := w.Close()
	if writeErr != nil || closeErr != nil {
		clear(nameKey)
		_ = fsys.Remove(metadataPath)
		if writeErr != nil {
			return nil, fmt.Errorf("write name archive metadata %q: %w", metadataPath, writeErr)
		}
		return nil, fmt.Errorf("finalize name archive metadata %q: %w", metadataPath, closeErr)
	}
	return nameKey, nil
}

func readNameArchiveKey(fsys efs.FS, metadataPath string, password []byte) ([]byte, error) {
	info, err := fsys.Lstat(metadataPath)
	if err != nil {
		return nil, err
	}
	if info.IsDir || info.IsSymlink {
		return nil, fmt.Errorf("name archive metadata %q is not a regular file", metadataPath)
	}
	r, err := fsys.Open(metadataPath)
	if err != nil {
		return nil, err
	}
	metadata, readErr := io.ReadAll(io.LimitReader(r, int64(cipher.NameArchiveMetadataSize+1)))
	closeErr := r.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	nameKey, err := cipher.OpenNameArchive(metadata, password)
	if err != nil {
		return nil, fmt.Errorf("open name archive metadata %q: %w", metadataPath, err)
	}
	return nameKey, nil
}

// sourceHasNameArchive recognizes and authenticates the root metadata marker
// so recursive decryption can omit it from the restored plaintext tree. A
// normal encrypted file that merely happens to be named .ers-archive remains
// a regular input because its contents begin with ERS1/ERS2, not ERSA1.
func sourceHasNameArchive(fsys efs.FS, root string, password []byte) (bool, error) {
	metadataPath := fsys.Join(root, nameArchiveMetadataFile)
	info, err := fsys.Lstat(metadataPath)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil || info.IsDir || info.IsSymlink {
		return false, nil
	}
	r, err := fsys.Open(metadataPath)
	if err != nil {
		return false, fmt.Errorf("open possible name archive metadata %q: %w", metadataPath, err)
	}
	metadata, readErr := io.ReadAll(io.LimitReader(r, int64(cipher.NameArchiveMetadataSize+1)))
	_ = r.Close()
	if readErr != nil {
		return false, fmt.Errorf("read possible name archive metadata %q: %w", metadataPath, readErr)
	}
	if !bytes.HasPrefix(metadata, []byte(cipher.NameArchiveMagic)) {
		return false, nil
	}
	nameKey, err := cipher.OpenNameArchive(metadata, password)
	if err != nil {
		return false, fmt.Errorf("open name archive metadata %q: %w", metadataPath, err)
	}
	clear(nameKey)
	return true, nil
}

// copyDir recreates the source directory tree at dst and copies its files
// through a bounded worker pool. Directory creation stays in the walker's
// goroutine, while independent file copies may run concurrently. A walk or
// worker error stops new work and is returned after every worker exits.
// Run has already rejected a symlinked destination root and confined dst
// to it, so dst.Path is known good here.
func copyDir(src, dst Endpoint, cfg Config, state *transferState) error {
	if err := dst.FS.MkdirAll(dst.Path); err != nil {
		return fmt.Errorf("create destination directory %q: %w", dst.Path, err)
	}
	if cfg.Encrypt && cfg.EncryptNames {
		nameKey, err := prepareNameArchive(dst.FS, dst.Path, cfg.Password)
		if err != nil {
			return err
		}
		defer clear(nameKey)
		state.nameKey = nameKey
		state.restoreRoot = dst.Path
	}
	skipNameArchiveMetadata := false
	if cfg.Decrypt {
		var err error
		skipNameArchiveMetadata, err = sourceHasNameArchive(src.FS, src.Path, cfg.Password)
		if err != nil {
			return err
		}
		state.restoreNames = skipNameArchiveMetadata
		state.restoreRoot = dst.Path
	}
	workers := startFileWorkers(cfg.Threads, src.FS, dst.FS, cfg, state)
	walkErr := walk(src.FS, src.Path, "", workers.stop, cfg.FollowSymlinks, state.warnings, func(relPath string, info efs.FileInfo) error {
		if skipNameArchiveMetadata && relPath == nameArchiveMetadataFile {
			return nil
		}
		dstPath := dst.FS.Join(dst.Path, relPath)
		if info.IsDir {
			if cfg.Encrypt && cfg.EncryptNames {
				obfuscated, err := obfuscatedRelativePath(state.nameKey, relPath)
				if err != nil {
					return err
				}
				dstPath = joinSlashRelative(dst.FS, dst.Path, obfuscated)
			}
			if state.restoreNames {
				return nil
			}
			return dst.FS.MkdirAll(dstPath)
		}
		return workers.submit(fileJob{
			srcPath: src.FS.Join(src.Path, relPath),
			dstPath: dstPath,
			relPath: relPath,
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
	relPath string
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
func startFileWorkers(threadCount int, srcFS, dstFS efs.FS, cfg Config, state *transferState) *fileWorkers {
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
					if err := copyFile(srcFS, job.srcPath, dstFS, job.dstPath, job.relPath, cfg, state); err != nil {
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

type warningCollector struct {
	mu       sync.Mutex
	messages []string
}

func (w *warningCollector) add(message string) {
	w.mu.Lock()
	w.messages = append(w.messages, message)
	w.mu.Unlock()
}

func (w *warningCollector) print(out io.Writer) {
	w.mu.Lock()
	messages := append([]string(nil), w.messages...)
	w.mu.Unlock()
	for _, message := range messages {
		fmt.Fprintf(out, "warning: %s\n", message)
	}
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
func walk(fsys efs.FS, root, rel string, stop <-chan struct{}, follow bool, warnings *warningCollector, fn func(relPath string, info efs.FileInfo) error) error {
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
		entryPath := fsys.Join(full, e.Name)
		if e.IsSymlink {
			if !follow {
				warnings.add(fmt.Sprintf("skipping symlink %q", entryPath))
				continue
			}
			followed, err := fsys.Stat(entryPath)
			if err != nil {
				return fmt.Errorf("follow symlink %q: %w", entryPath, err)
			}
			e = followed
		}
		childRel := e.Name
		if rel != "" {
			childRel = rel + "/" + e.Name
		}
		if e.IsDir {
			if err := fn(childRel, e); err != nil {
				return err
			}
			if err := walk(fsys, root, childRel, stop, follow, warnings, fn); err != nil {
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
// name with a stable keyed hash of archiveRelativePath and embeds the original
// name in the ciphertext; decryption restores a validated embedded name before
// the final rename.
func copyFile(srcFS efs.FS, srcPath string, dstFS efs.FS, dstPath, archiveRelativePath string, cfg Config, state *transferState) error {
	if srcInfo, err := srcFS.Lstat(srcPath); err != nil {
		return fmt.Errorf("stat source %q: %w", srcPath, err)
	} else if srcInfo.IsSymlink {
		if !cfg.FollowSymlinks {
			state.warnings.add(fmt.Sprintf("skipping symlink %q", srcPath))
			return nil
		}
		if srcInfo, err = srcFS.Stat(srcPath); err != nil {
			return fmt.Errorf("follow source symlink %q: %w", srcPath, err)
		}
	}

	embedName := ""
	if cfg.Encrypt && cfg.EncryptNames {
		embedName = archiveRelativePath
		obfuscatedRel, err := obfuscatedRelativePath(state.nameKey, archiveRelativePath)
		if err != nil {
			return fmt.Errorf("obfuscate name for %q: %w", srcPath, err)
		}
		if state.restoreRoot != "" {
			dstPath = joinSlashRelative(dstFS, state.restoreRoot, obfuscatedRel)
		} else {
			dstPath = dstFS.Join(dstFS.Dir(dstPath), dstFS.Base(obfuscatedRel))
		}
	}

	finalPath := dstPath

	src, err := srcFS.Open(srcPath)
	if err != nil {
		return fmt.Errorf("open %q: %w", srcPath, err)
	}
	defer src.Close()

	tempDir := dstFS.Dir(finalPath)
	if state.restoreNames {
		tempDir = state.restoreRoot
	}
	if err := dstFS.MkdirAll(tempDir); err != nil {
		return fmt.Errorf("create output directory for %q: %w", finalPath, err)
	}
	dst, tempPath, err := dstFS.CreateTemp(tempDir)
	if err != nil {
		return fmt.Errorf("create temporary output for %q: %w", finalPath, err)
	}

	recoveredName, err := transferContents(dst, src, cfg, embedName)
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
		if state.restoreNames {
			if !safeRelativePath(recoveredName) {
				_ = dstFS.Remove(tempPath)
				return fmt.Errorf("refusing unsafe embedded relative path %q", recoveredName)
			}
			finalPath = joinSlashRelative(dstFS, state.restoreRoot, recoveredName)
		} else {
			if !safePathComponent(recoveredName) {
				_ = dstFS.Remove(tempPath)
				return fmt.Errorf("refusing unsafe embedded file name %q", recoveredName)
			}
			finalPath = dstFS.Join(dstFS.Dir(finalPath), recoveredName)
		}
	}
	if err := dstFS.MkdirAll(dstFS.Dir(finalPath)); err != nil {
		_ = dstFS.Remove(tempPath)
		return fmt.Errorf("create output directory for %q: %w", finalPath, err)
	}
	if err := dstFS.Rename(tempPath, finalPath); err != nil {
		_ = dstFS.Remove(tempPath)
		return fmt.Errorf("finalize output %q: %w", finalPath, err)
	}
	// Only report success now that the file is fully written and renamed
	// into place; a failure above returns without printing this line.
	if cfg.Verbose {
		fmt.Fprintf(cfg.Out, "%s -> %s\n", srcPath, finalPath)
	}
	if recoveredName != "" && cfg.Verbose {
		fmt.Fprintf(cfg.Out, "  restored name -> %s\n", finalPath)
	}
	return nil
}

// safePathComponent reports whether name is safe to use as one output path
// component. It rejects empty, traversal, absolute, separator-containing, and
// platform-volume names recovered from untrusted encrypted metadata.
func safeRelativePath(name string) bool {
	if name == "" || strings.HasPrefix(name, "/") || strings.ContainsAny(name, "\\\x00") {
		return false
	}
	for _, part := range strings.Split(name, "/") {
		if !safePathComponent(part) {
			return false
		}
	}
	return true
}

func obfuscatedRelativePath(nameKey []byte, rel string) (string, error) {
	if !safeRelativePath(rel) {
		return "", fmt.Errorf("unsafe archive-relative path %q", rel)
	}
	parts := strings.Split(rel, "/")
	for i := range parts {
		name, err := cipher.ObfuscatedName(nameKey, strings.Join(parts[:i+1], "/"))
		if err != nil {
			return "", err
		}
		parts[i] = name
	}
	return strings.Join(parts, "/"), nil
}

// joinSlashRelative appends a canonical slash-separated relative path through
// the filesystem abstraction. Converting it with filepath.FromSlash would
// turn separators into literal backslashes when an ers client on Windows
// writes to an SFTP server, whose paths always use slashes.
func joinSlashRelative(fsys efs.FS, root, rel string) string {
	return fsys.Join(append([]string{root}, strings.Split(rel, "/")...)...)
}

func safePathComponent(name string) bool {
	return name != "" && name != "." && name != ".." &&
		!strings.ContainsAny(name, "/\\\x00") &&
		!filepath.IsAbs(name) && !path.IsAbs(name) && filepath.VolumeName(name) == ""
}

// transferContents copies (optionally encrypting/decrypting) src into
// dst. embedName, when non-empty, is embedded in the ciphertext during
// encryption. The returned name is the original file name recovered
// during decryption, if the container had one embedded ("" otherwise).
func transferContents(dst io.Writer, src io.Reader, cfg Config, embedName string) (string, error) {
	switch {
	case cfg.Encrypt:
		return "", cipher.Encrypt(dst, src, cfg.Suite, cfg.Password, embedName, cfg.Compress)
	case cfg.Decrypt:
		return cipher.Decrypt(dst, src, cfg.Password, cipher.DecryptOptions{AllowLegacy: cfg.AllowLegacy})
	default:
		_, err := io.Copy(dst, src)
		return "", err
	}
}
