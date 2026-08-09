package efs

import (
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Local implements FS on top of the local operating system filesystem.
//
// The zero value is unconfined: paths are resolved normally, which is what
// a copy source needs. Confine returns a Local anchored at a directory via
// os.Root, which is what the transfer engine uses for destinations.
type Local struct {
	root     *os.Root
	rootPath string
}

func NewLocal() Local { return Local{} }

// Confine anchors every subsequent operation at dir, so that nothing this
// FS creates, renames, chmods, or removes can land outside that tree.
//
// Symlinks within dir itself are followed. dir is the path the user typed,
// and refusing to traverse it would break ordinary destinations on macOS,
// where /tmp and /var are themselves symlinks. What confinement rules out
// is escaping the tree afterwards: os.Root resolves each path against a
// held directory handle, so a symlink planted inside the destination while
// a recursive copy is running cannot redirect a write outside it, and a
// check can no longer be raced against the operation it guards.
//
// Below the root, os.Root follows only relative symlinks that stay inside
// the tree; absolute symlinks are refused whatever they point at. ers
// never creates symlinks in a destination, so this only affects links that
// were already there, which is exactly the case worth refusing.
func (l Local) Confine(dir string) (FS, func(), error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, nil, err
	}
	if err := mkdirAllNoSymlinks(abs); err != nil {
		return nil, nil, err
	}
	root, err := os.OpenRoot(abs)
	if err != nil {
		return nil, nil, err
	}
	return Local{root: root, rootPath: abs}, func() { _ = root.Close() }, nil
}

// rel maps a path onto its location within the confinement root, rejecting
// anything outside it. os.Root enforces the same boundary itself; resolving
// here is what lets the FS interface stay path-based, and it turns an
// out-of-tree path into a clear error rather than an opaque one.
func (l Local) rel(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(l.rootPath, abs)
	if err != nil {
		return "", err
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", &os.PathError{Op: "resolve", Path: p, Err: os.ErrPermission}
	}
	return rel, nil
}

func toFileInfo(fi os.FileInfo) FileInfo {
	return FileInfo{
		Name:      fi.Name(),
		Size:      fi.Size(),
		Mode:      fi.Mode(),
		ModTime:   fi.ModTime(),
		IsDir:     fi.IsDir(),
		IsSymlink: fi.Mode()&os.ModeSymlink != 0,
	}
}

func (l Local) Stat(path string) (FileInfo, error) {
	if l.root == nil {
		fi, err := os.Stat(path)
		if err != nil {
			return FileInfo{}, err
		}
		return toFileInfo(fi), nil
	}
	rel, err := l.rel(path)
	if err != nil {
		return FileInfo{}, err
	}
	fi, err := l.root.Stat(rel)
	if err != nil {
		return FileInfo{}, err
	}
	return toFileInfo(fi), nil
}

func (l Local) Lstat(path string) (FileInfo, error) {
	if l.root == nil {
		fi, err := os.Lstat(path)
		if err != nil {
			return FileInfo{}, err
		}
		return toFileInfo(fi), nil
	}
	rel, err := l.rel(path)
	if err != nil {
		return FileInfo{}, err
	}
	fi, err := l.root.Lstat(rel)
	if err != nil {
		return FileInfo{}, err
	}
	return toFileInfo(fi), nil
}

func (l Local) Open(path string) (io.ReadCloser, error) {
	if l.root == nil {
		return os.Open(path)
	}
	rel, err := l.rel(path)
	if err != nil {
		return nil, err
	}
	return l.root.Open(rel)
}

// CreateTemp creates an exclusive temporary file in dir at mode 0600. When
// confined it goes through os.Root, which both sets the mode at creation
// and guarantees the file lands inside the destination tree.
func (l Local) CreateTemp(dir string) (io.WriteCloser, string, error) {
	if l.root == nil {
		if err := mkdirAllNoSymlinks(dir); err != nil {
			return nil, "", err
		}
		f, err := os.CreateTemp(dir, ".ers-")
		if err != nil {
			return nil, "", err
		}
		return f, f.Name(), nil
	}

	rel, err := l.rel(dir)
	if err != nil {
		return nil, "", err
	}
	if rel != "." {
		if err := l.root.MkdirAll(rel, 0o700); err != nil {
			return nil, "", err
		}
	}
	var lastErr error
	for range 10 {
		name, err := randomTempName()
		if err != nil {
			return nil, "", err
		}
		relPath := filepath.Join(rel, name)
		f, err := l.root.OpenFile(relPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			return f, filepath.Join(dir, name), nil
		}
		lastErr = err
		if !os.IsExist(err) {
			return nil, "", err
		}
	}
	return nil, "", lastErr
}

func (l Local) CreateExclusive(path string) (io.WriteCloser, error) {
	if l.root == nil {
		if err := mkdirAllNoSymlinks(filepath.Dir(path)); err != nil {
			return nil, err
		}
		return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	}
	rel, err := l.rel(path)
	if err != nil {
		return nil, err
	}
	return l.root.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
}

func (l Local) MkdirAll(path string) error {
	if l.root == nil {
		return mkdirAllNoSymlinks(path)
	}
	rel, err := l.rel(path)
	if err != nil {
		return err
	}
	if rel == "." {
		return nil // the confinement root itself already exists
	}
	return l.root.MkdirAll(rel, 0o700)
}

func (l Local) ReadDir(path string) ([]FileInfo, error) {
	if l.root == nil {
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

	rel, err := l.rel(path)
	if err != nil {
		return nil, err
	}
	f, err := l.root.Open(rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	entries, err := f.ReadDir(-1)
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

func (l Local) Remove(path string) error {
	if l.root == nil {
		return os.Remove(path)
	}
	rel, err := l.rel(path)
	if err != nil {
		return err
	}
	return l.root.Remove(rel)
}

func (l Local) Rename(oldPath, newPath string) error {
	if l.root == nil {
		return os.Rename(oldPath, newPath)
	}
	oldRel, err := l.rel(oldPath)
	if err != nil {
		return err
	}
	newRel, err := l.rel(newPath)
	if err != nil {
		return err
	}
	return l.root.Rename(oldRel, newRel)
}

func (l Local) Chmod(path string, mode os.FileMode) error {
	if l.root == nil {
		return os.Chmod(path, mode)
	}
	rel, err := l.rel(path)
	if err != nil {
		return err
	}
	return l.root.Chmod(rel, mode)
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
