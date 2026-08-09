package transfer

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/nealk/ers/internal/testsshd"
)

// SFTP's OPEN carries no mode here, so the server creates the file with
// its own default, typically 0666 masked by the remote umask. Restricting
// it only after the data had been written left the file readable by every
// other account on the remote host for the whole upload. The mode must
// therefore already be restrictive when CreateTemp returns, before a
// single byte of content exists.
func TestRemoteTempFileIsRestrictedBeforeAnyDataIsWritten(t *testing.T) {
	srv, err := testsshd.Start("testuser", "testpass")
	if err != nil {
		t.Fatalf("start test sshd: %v", err)
	}
	defer srv.Close()

	dir := t.TempDir()
	endpoint, cleanup := remoteEndpoint(t, srv, dir)
	defer cleanup()

	w, tempPath, err := endpoint.FS.CreateTemp(dir)
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	defer func() {
		w.Close()
		_ = endpoint.FS.Remove(tempPath)
	}()

	// Stat locally: the test server serves the real filesystem, so this is
	// the mode a co-tenant on the remote host would see right now.
	info, err := os.Stat(tempPath)
	if err != nil {
		t.Fatalf("stat temp file: %v", err)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		t.Fatalf("temp file created with mode %#o, want no group or other access", perm)
	}
	if filepath.Dir(tempPath) != dir {
		t.Fatalf("temp file %q was not created in %q", tempPath, dir)
	}
}
