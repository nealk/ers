// Package efs defines a minimal filesystem abstraction implemented by
// both the local disk and remote SFTP servers, so the transfer engine
// can treat local and remote endpoints uniformly.
package efs

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"os"
	"time"
)

// FileInfo is a minimal, platform/protocol independent stat result.
type FileInfo struct {
	Name      string
	Size      int64
	Mode      os.FileMode
	ModTime   time.Time
	IsDir     bool
	IsSymlink bool
}

// FS is implemented by both the local filesystem and a remote SFTP
// connection.
type FS interface {
	// Stat returns file info for path. The returned error satisfies
	// os.IsNotExist when path does not exist.
	Stat(path string) (FileInfo, error)
	// Lstat returns file info without following a final symlink.
	Lstat(path string) (FileInfo, error)
	// Open opens path for reading.
	Open(path string) (io.ReadCloser, error)
	// CreateTemp creates an exclusive temporary file in dir, creating any
	// missing parent directories first. It returns the file and its path.
	CreateTemp(dir string) (io.WriteCloser, string, error)
	// CreateExclusive creates path only if it does not already exist. It is
	// used for small archive metadata whose first writer establishes a stable
	// namespace shared by later transfers.
	CreateExclusive(path string) (io.WriteCloser, error)
	// MkdirAll creates path and any missing parents.
	MkdirAll(path string) error
	// ReadDir lists the immediate contents of path.
	ReadDir(path string) ([]FileInfo, error)
	// Join joins path elements using this filesystem's separator
	// convention.
	Join(elem ...string) string
	// Base returns the last element of path.
	Base(path string) string
	// Dir returns all but the last element of path.
	Dir(path string) string
	// Remove deletes the file at path. Used to clean up partially
	// written output after a failed transfer.
	Remove(path string) error
	// Rename renames (moves) oldPath to newPath. Used to restore a
	// file's original name after decrypting a name-obfuscated file.
	Rename(oldPath, newPath string) error
	// Chmod changes the permissions of a file created by this transfer.
	Chmod(path string, mode os.FileMode) error
	// Confine returns an FS whose operations cannot escape dir, together
	// with a release function to call once the transfer is finished. The
	// transfer engine confines the destination so that a symlink appearing
	// inside the tree mid-copy cannot redirect a write outside it.
	// Implementations that cannot enforce this return themselves unchanged.
	Confine(dir string) (FS, func(), error)
}

// randomTempName returns an unpredictable name for an in-progress transfer
// output. Output is written under this name and renamed into place only
// once it is complete.
func randomTempName() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return ".ers-" + hex.EncodeToString(b), nil
}
