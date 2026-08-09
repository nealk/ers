// Package transfer implements the core file/directory copy engine used
// by ers, including optional client-side encryption/decryption and
// recursive directory copies.
package transfer

import (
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

	if err := transferContents(dst, src, opts); err != nil {
		dst.Close()
		_ = dstFS.Remove(dstPath) // best-effort cleanup of partial output
		return fmt.Errorf("copy %q to %q: %w", srcPath, dstPath, err)
	}
	if err := dst.Close(); err != nil {
		_ = dstFS.Remove(dstPath)
		return fmt.Errorf("finalize %q: %w", dstPath, err)
	}
	return nil
}

func transferContents(dst io.Writer, src io.Reader, opts Options) error {
	switch {
	case opts.Encrypt:
		return cipher.Encrypt(dst, src, opts.Suite, opts.Password)
	case opts.Decrypt:
		return cipher.Decrypt(dst, src, opts.Password)
	default:
		_, err := io.Copy(dst, src)
		return err
	}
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
