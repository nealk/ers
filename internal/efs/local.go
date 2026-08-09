package efs

import (
	"io"
	"os"
	"path/filepath"
)

// Local implements FS on top of the local operating system filesystem.
type Local struct{}

func NewLocal() Local { return Local{} }

func (Local) Stat(path string) (FileInfo, error) {
	fi, err := os.Stat(path)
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

func (Local) Lstat(path string) (FileInfo, error) {
	fi, err := os.Lstat(path)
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

func (Local) Open(path string) (io.ReadCloser, error) {
	return os.Open(path)
}

func (Local) CreateTemp(dir string) (io.WriteCloser, string, error) {
	if err := mkdirAllNoSymlinks(dir); err != nil {
		return nil, "", err
	}
	f, err := os.CreateTemp(dir, ".ers-")
	if err != nil {
		return nil, "", err
	}
	return f, f.Name(), nil
}

func (Local) MkdirAll(path string) error {
	return mkdirAllNoSymlinks(path)
}

func (Local) ReadDir(path string) ([]FileInfo, error) {
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	out := make([]FileInfo, 0, len(entries))
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			return nil, err
		}
		out = append(out, FileInfo{
			Name:      e.Name(),
			Size:      info.Size(),
			Mode:      info.Mode(),
			ModTime:   info.ModTime(),
			IsDir:     e.IsDir(),
			IsSymlink: e.Type()&os.ModeSymlink != 0,
		})
	}
	return out, nil
}

func (Local) Join(elem ...string) string {
	return filepath.Join(elem...)
}

func (Local) Base(path string) string {
	return filepath.Base(path)
}

func (Local) Dir(path string) string {
	return filepath.Dir(path)
}

func (Local) Remove(path string) error {
	return os.Remove(path)
}

func (Local) Rename(oldPath, newPath string) error {
	return os.Rename(oldPath, newPath)
}

func (Local) Chmod(path string, mode os.FileMode) error {
	return os.Chmod(path, mode)
}

// mkdirAllNoSymlinks creates path while refusing it when the final path is a
// symlink. Callers use it before creating output files.
func mkdirAllNoSymlinks(path string) error {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return &os.PathError{Op: "mkdir", Path: path, Err: os.ErrPermission}
		}
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return &os.PathError{Op: "mkdir", Path: path, Err: os.ErrPermission}
	}
	return nil
}
