package efs

import (
	"io"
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
		Name:    fi.Name(),
		Size:    fi.Size(),
		Mode:    fi.Mode(),
		ModTime: fi.ModTime(),
		IsDir:   fi.IsDir(),
	}, nil
}

func (s SFTP) Open(p string) (io.ReadCloser, error) {
	return s.client.Open(p)
}

func (s SFTP) Create(p string) (io.WriteCloser, error) {
	if dir := path.Dir(p); dir != "." && dir != "/" {
		if err := s.client.MkdirAll(dir); err != nil {
			return nil, err
		}
	}
	f, err := s.client.Create(p)
	if err != nil {
		return nil, err
	}
	return f, nil
}

func (s SFTP) MkdirAll(p string) error {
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
			Name:    fi.Name(),
			Size:    fi.Size(),
			Mode:    fi.Mode(),
			ModTime: fi.ModTime(),
			IsDir:   fi.IsDir(),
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

func (s SFTP) Rename(oldPath, newPath string) error {
	return s.client.Rename(oldPath, newPath)
}
