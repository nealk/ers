// Package transfer implements the core file/directory copy engine used
// by ers, including optional client-side encryption/decryption and
// recursive directory copies.
package transfer

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"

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
	Suite     cipher.Suite
	Password  []byte

	// EncryptNames, when used with Encrypt, stores each file under a
	// random name at the destination and embeds the original base
	// name (encrypted) in the container instead. Decrypt automatically
	// restores the original name for any file that has one embedded,
	// regardless of whether this flag is set.
	EncryptNames bool

	Verbose bool
	Out     io.Writer
}

// Run copies src to dst according to opts.
func Run(src, dst Endpoint, opts Options) error {
	if opts.Out == nil {
		opts.Out = os.Stdout
	}

	srcInfo, err := src.FS.Stat(src.Path)
	if err != nil {
		return fmt.Errorf("stat source %q: %w", src.Path, err)
	}

	if srcInfo.IsDir {
		if !opts.Recursive {
			return fmt.Errorf("%q is a directory; use -r to copy directories", src.Path)
		}
		return copyDir(src, dst, opts)
	}

	dstPath := dst.Path
	if dstInfo, err := dst.FS.Stat(dst.Path); err == nil && dstInfo.IsDir {
		dstPath = dst.FS.Join(dst.Path, src.FS.Base(src.Path))
	}
	return copyFile(src.FS, src.Path, dst.FS, dstPath, opts)
}

func copyDir(src, dst Endpoint, opts Options) error {
	return walk(src.FS, src.Path, "", func(relPath string, info efs.FileInfo) error {
		dstPath := dst.FS.Join(dst.Path, relPath)
		if info.IsDir {
			return dst.FS.MkdirAll(dstPath)
		}
		srcPath := src.FS.Join(src.Path, relPath)
		return copyFile(src.FS, srcPath, dst.FS, dstPath, opts)
	})
}

// walk visits every file and directory under root (relative path ""
// is root itself), calling fn with a path relative to root, using
// "/"-separated relative paths regardless of the underlying FS.
func walk(fsys efs.FS, root, rel string, fn func(relPath string, info efs.FileInfo) error) error {
	full := root
	if rel != "" {
		full = fsys.Join(root, rel)
	}
	entries, err := fsys.ReadDir(full)
	if err != nil {
		return fmt.Errorf("read directory %q: %w", full, err)
	}
	for _, e := range entries {
		childRel := e.Name
		if rel != "" {
			childRel = rel + "/" + e.Name
		}
		if e.IsDir {
			if err := fn(childRel, e); err != nil {
				return err
			}
			if err := walk(fsys, root, childRel, fn); err != nil {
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

func copyFile(srcFS efs.FS, srcPath string, dstFS efs.FS, dstPath string, opts Options) error {
	embedName := ""
	if opts.Encrypt && opts.EncryptNames {
		embedName = srcFS.Base(srcPath)
		randomName, err := randomFileName()
		if err != nil {
			return fmt.Errorf("generate random name for %q: %w", srcPath, err)
		}
		dstPath = dstFS.Join(dstFS.Dir(dstPath), randomName)
	}

	if opts.Verbose {
		fmt.Fprintf(opts.Out, "%s -> %s\n", srcPath, dstPath)
	}

	if !opts.Encrypt && !opts.Decrypt {
		if identical(srcFS, srcPath, dstFS, dstPath) {
			if opts.Verbose {
				fmt.Fprintf(opts.Out, "  skipped (unchanged)\n")
			}
			return nil
		}
	}

	src, err := srcFS.Open(srcPath)
	if err != nil {
		return fmt.Errorf("open %q: %w", srcPath, err)
	}
	defer src.Close()

	dst, err := dstFS.Create(dstPath)
	if err != nil {
		return fmt.Errorf("create %q: %w", dstPath, err)
	}

	recoveredName, err := transferContents(dst, src, opts, embedName)
	if err != nil {
		dst.Close()
		_ = dstFS.Remove(dstPath) // best-effort cleanup of partial output
		return fmt.Errorf("copy %q to %q: %w", srcPath, dstPath, err)
	}
	if err := dst.Close(); err != nil {
		_ = dstFS.Remove(dstPath)
		return fmt.Errorf("finalize %q: %w", dstPath, err)
	}

	if recoveredName != "" {
		restoredPath := dstFS.Join(dstFS.Dir(dstPath), recoveredName)
		if restoredPath != dstPath {
			if err := dstFS.Rename(dstPath, restoredPath); err != nil {
				return fmt.Errorf("restore original name for %q: %w", dstPath, err)
			}
			if opts.Verbose {
				fmt.Fprintf(opts.Out, "  restored name -> %s\n", restoredPath)
			}
		}
	}
	return nil
}

// transferContents copies (optionally encrypting/decrypting) src into
// dst. embedName, when non-empty, is embedded in the ciphertext during
// encryption. The returned name is the original file name recovered
// during decryption, if the container had one embedded ("" otherwise).
func transferContents(dst io.Writer, src io.Reader, opts Options, embedName string) (string, error) {
	switch {
	case opts.Encrypt:
		return "", cipher.Encrypt(dst, src, opts.Suite, opts.Password, embedName)
	case opts.Decrypt:
		return cipher.Decrypt(dst, src, opts.Password)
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

// identical reports whether dst already contains the same content as
// src, using size and modification time as a cheap heuristic (like
// rsync's default quick-check).
func identical(srcFS efs.FS, srcPath string, dstFS efs.FS, dstPath string) bool {
	srcInfo, err := srcFS.Stat(srcPath)
	if err != nil {
		return false
	}
	dstInfo, err := dstFS.Stat(dstPath)
	if err != nil {
		return false
	}
	if srcInfo.Size != dstInfo.Size {
		return false
	}
	return !dstInfo.ModTime.Before(srcInfo.ModTime)
}
