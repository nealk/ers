package efs

import (
	"fmt"
	"io"
	"os"
	"path"

	"github.com/pkg/sftp"
)

// SFTP implements FS on top of a remote SFTP connection. Remote paths
// always use "/" separators regardless of the remote server's OS.
type SFTP struct {
	client *sftp.Client
}

func NewSFTP(client *sftp.Client) SFTP {
	return SFTP{client: client}
}

func (s SFTP) Stat(p string) (FileInfo, error) {
	fi, err := s.client.Stat(p)
	if err != nil {
		return FileInfo{}, err
	}
	return FileInfo{
		Name:      fi.Name(),
		Size:      fi.Size(),
		Mode:      fi.Mode(),
		ModTime:   fi.ModTime(),
		IsDir:     fi.IsDir(),
		IsSymlink: fi.Mode()&os.ModeSymlink != 0,
	}, nil
}

func (s SFTP) Lstat(p string) (FileInfo, error) {
	fi, err := s.client.Lstat(p)
	if err != nil {
		return FileInfo{}, err
	}
	return FileInfo{
		Name:      fi.Name(),
		Size:      fi.Size(),
		Mode:      fi.Mode(),
		ModTime:   fi.ModTime(),
		IsDir:     fi.IsDir(),
		IsSymlink: fi.Mode()&os.ModeSymlink != 0,
	}, nil
}

func (s SFTP) Open(p string) (io.ReadCloser, error) {
	return s.client.Open(p)
}

// CreateTemp creates a cryptographically random, exclusive temporary file in
// dir. It checks dir before and after creation, rejecting it if the final
// directory path is a symlink when preparing transfer output.
//
// The file's mode is restricted as soon as it exists rather than after the
// transfer finishes. SFTP's OPEN carries no mode here (pkg/sftp sends no
// ATTRS), so the server creates the file with its own default, typically
// 0666 masked by the remote umask. Waiting until the data was written would
// leave the file readable by every other account on the remote host for the
// whole duration of the upload. A SETSTAT immediately after OPEN narrows
// that to a single round trip; it cannot be closed entirely without a
// protocol-level create-with-mode, so a co-tenant who opens the file inside
// that window still keeps a usable descriptor.
func (s SFTP) CreateTemp(dir string) (io.WriteCloser, string, error) {
	if dir != "." && dir != "/" {
		if info, err := s.Lstat(dir); err == nil && info.IsSymlink {
			return nil, "", os.ErrPermission
		}
		if err := s.client.MkdirAll(dir); err != nil {
			return nil, "", err
		}
		if info, err := s.Lstat(dir); err != nil {
			return nil, "", err
		} else if info.IsSymlink {
			return nil, "", os.ErrPermission
		}
	}
	var lastErr error
	for range 10 {
		name, err := randomTempName()
		if err != nil {
			return nil, "", err
		}
		p := path.Join(dir, name)
		f, err := s.client.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
		if err == nil {
			if cerr := s.client.Chmod(p, 0o600); cerr != nil {
				f.Close()
				_ = s.client.Remove(p)
				return nil, "", fmt.Errorf("restrict permissions on %q: %w", p, cerr)
			}
			return f, p, nil
		}
		lastErr = err
		if !os.IsExist(err) {
			return nil, "", err
		}
	}
	return nil, "", lastErr
}

func (s SFTP) CreateExclusive(p string) (io.WriteCloser, error) {
	f, err := s.client.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return nil, err
	}
	if err := s.client.Chmod(p, 0o600); err != nil {
		_ = f.Close()
		_ = s.client.Remove(p)
		return nil, fmt.Errorf("restrict permissions on %q: %w", p, err)
	}
	return f, nil
}

func (s SFTP) MkdirAll(p string) error {
	if info, err := s.Lstat(p); err == nil && info.IsSymlink {
		return os.ErrPermission
	}
	return s.client.MkdirAll(p)
}

func (s SFTP) ReadDir(p string) ([]FileInfo, error) {
	entries, err := s.client.ReadDir(p)
	if err != nil {
		return nil, err
	}
	out := make([]FileInfo, 0, len(entries))
	for _, fi := range entries {
		out = append(out, FileInfo{
			Name:      fi.Name(),
			Size:      fi.Size(),
			Mode:      fi.Mode(),
			ModTime:   fi.ModTime(),
			IsDir:     fi.IsDir(),
			IsSymlink: fi.Mode()&os.ModeSymlink != 0,
		})
	}
	return out, nil
}

func (s SFTP) Join(elem ...string) string {
	return path.Join(elem...)
}

func (s SFTP) Base(p string) string {
	return path.Base(p)
}

func (s SFTP) Dir(p string) string {
	return path.Dir(p)
}

func (s SFTP) Remove(p string) error {
	return s.client.Remove(p)
}

// Rename atomically replaces newPath when the server supports OpenSSH's
// posix-rename extension. Standard SFTP rename is retained as a fallback for
// servers without that extension, but some servers reject it when newPath
// already exists.
func (s SFTP) Rename(oldPath, newPath string) error {
	if err := s.client.PosixRename(oldPath, newPath); err == nil {
		return nil
	}
	return s.client.Rename(oldPath, newPath)
}

func (s SFTP) Chmod(p string, mode os.FileMode) error {
	return s.client.Chmod(p, mode)
}

// Confine reports that SFTP cannot enforce destination confinement and
// returns itself unchanged. SFTP has no equivalent of os.Root: every
// operation is a fresh path lookup performed by the remote server, so
// there is no handle to anchor against and no way to make a check and the
// operation it guards atomic. Remote destinations therefore rely on the
// per-path symlink checks above.
func (s SFTP) Confine(string) (FS, func(), error) {
	return s, func() {}, nil
}
