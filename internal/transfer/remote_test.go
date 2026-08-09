package transfer

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/nealk/ers/internal/cipher"
	"github.com/nealk/ers/internal/efs"
	"github.com/nealk/ers/internal/sshclient"
	"github.com/nealk/ers/internal/testsshd"
)

// remoteEndpoint dials the given in-process test SSH server and
// returns a transfer.Endpoint backed by a real SFTP connection, plus a
// cleanup function to close it.
func remoteEndpoint(t *testing.T, srv *testsshd.Server, path string) (Endpoint, func()) {
	t.Helper()

	host, portStr, err := net.SplitHostPort(srv.Addr)
	if err != nil {
		t.Fatalf("split host/port: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parse port: %v", err)
	}

	sshClient, err := sshclient.Connect(sshclient.Options{
		User:            srv.User,
		Host:            host,
		Port:            port,
		Password:        srv.Password,
		HostKeyCallback: ssh.FixedHostKey(srv.HostKey),
	})
	if err != nil {
		t.Fatalf("sshclient.Connect: %v", err)
	}

	sftpClient, err := sftp.NewClient(sshClient)
	if err != nil {
		sshClient.Close()
		t.Fatalf("sftp.NewClient: %v", err)
	}

	cleanup := func() {
		sftpClient.Close()
		sshClient.Close()
	}
	return Endpoint{FS: efs.NewSFTP(sftpClient), Path: path}, cleanup
}

func TestRunRemoteUploadAndDownload(t *testing.T) {
	srv, err := testsshd.Start("testuser", "testpass")
	if err != nil {
		t.Fatalf("start test sshd: %v", err)
	}
	defer srv.Close()

	local := efs.NewLocal()
	localRoot := t.TempDir()
	srcPath := filepath.Join(localRoot, "file.txt")
	writeFile(t, srcPath, "hello over real ssh/sftp\n")

	remoteRoot := t.TempDir()
	remotePath := filepath.Join(remoteRoot, "uploaded.txt")

	remoteDst, cleanup := remoteEndpoint(t, srv, remotePath)
	defer cleanup()

	if err := Run(Endpoint{FS: local, Path: srcPath}, remoteDst, Options{}); err != nil {
		t.Fatalf("upload Run: %v", err)
	}
	requireFileContent(t, remotePath, "hello over real ssh/sftp\n")

	// Download it back down through a fresh connection.
	remoteSrc, cleanup2 := remoteEndpoint(t, srv, remotePath)
	defer cleanup2()

	downloadPath := filepath.Join(localRoot, "downloaded.txt")
	if err := Run(remoteSrc, Endpoint{FS: local, Path: downloadPath}, Options{}); err != nil {
		t.Fatalf("download Run: %v", err)
	}
	requireFileContent(t, downloadPath, "hello over real ssh/sftp\n")
}

func TestRunRemoteUploadReplacesExistingFile(t *testing.T) {
	srv, err := testsshd.Start("testuser", "testpass")
	if err != nil {
		t.Fatalf("start test sshd: %v", err)
	}
	defer srv.Close()

	local := efs.NewLocal()
	localRoot := t.TempDir()
	srcPath := filepath.Join(localRoot, "file.txt")
	writeFile(t, srcPath, "replacement content\n")

	remoteRoot := t.TempDir()
	remotePath := filepath.Join(remoteRoot, "file.txt")
	writeFile(t, remotePath, "stale content\n")

	remoteDst, cleanup := remoteEndpoint(t, srv, remotePath)
	defer cleanup()

	if err := Run(Endpoint{FS: local, Path: srcPath}, remoteDst, Options{}); err != nil {
		t.Fatalf("replace remote file: %v", err)
	}
	requireFileContent(t, remotePath, "replacement content\n")
}

func TestRunRemoteRecursiveUploadAndDownload(t *testing.T) {
	srv, err := testsshd.Start("testuser", "testpass")
	if err != nil {
		t.Fatalf("start test sshd: %v", err)
	}
	defer srv.Close()

	local := efs.NewLocal()
	localRoot := t.TempDir()
	srcDir := filepath.Join(localRoot, "src")
	buildTree(t, srcDir)

	remoteRoot := t.TempDir()
	remoteDirPath := filepath.Join(remoteRoot, "uploaded")

	remoteDst, cleanup := remoteEndpoint(t, srv, remoteDirPath)
	defer cleanup()

	if err := Run(Endpoint{FS: local, Path: srcDir}, remoteDst, Options{Recursive: true, Threads: 4}); err != nil {
		t.Fatalf("recursive upload Run: %v", err)
	}
	requireTreeEqual(t, remoteDirPath, testTree)

	remoteSrc, cleanup2 := remoteEndpoint(t, srv, remoteDirPath)
	defer cleanup2()

	downloadDir := filepath.Join(localRoot, "downloaded")
	if err := Run(remoteSrc, Endpoint{FS: local, Path: downloadDir}, Options{Recursive: true, Threads: 4}); err != nil {
		t.Fatalf("recursive download Run: %v", err)
	}
	requireTreeEqual(t, downloadDir, testTree)
}

func TestRunRemoteEncryptUploadDecryptDownload(t *testing.T) {
	srv, err := testsshd.Start("testuser", "testpass")
	if err != nil {
		t.Fatalf("start test sshd: %v", err)
	}
	defer srv.Close()

	local := efs.NewLocal()
	localRoot := t.TempDir()
	srcDir := filepath.Join(localRoot, "src")
	buildTree(t, srcDir)

	remoteRoot := t.TempDir()
	remoteDirPath := filepath.Join(remoteRoot, "uploaded-encrypted")
	password := []byte("remote round trip password")

	remoteDst, cleanup := remoteEndpoint(t, srv, remoteDirPath)
	defer cleanup()

	err = Run(Endpoint{FS: local, Path: srcDir}, remoteDst, Options{
		Recursive: true,
		Encrypt:   true,
		Suite:     cipher.ChaCha20Poly1305,
		Password:  password,
	})
	if err != nil {
		t.Fatalf("encrypted upload Run: %v", err)
	}

	// The remote copies must be encrypted, not plaintext.
	for rel, plaintext := range testTree {
		got := readFile(t, filepath.Join(remoteDirPath, filepath.FromSlash(rel)))
		if got == plaintext {
			t.Fatalf("remote file %s is plaintext; encryption did not happen over the wire", rel)
		}
	}

	remoteSrc, cleanup2 := remoteEndpoint(t, srv, remoteDirPath)
	defer cleanup2()

	downloadDir := filepath.Join(localRoot, "downloaded-decrypted")
	err = Run(remoteSrc, Endpoint{FS: local, Path: downloadDir}, Options{
		Recursive: true,
		Decrypt:   true,
		Password:  password,
	})
	if err != nil {
		t.Fatalf("decrypted download Run: %v", err)
	}
	requireTreeEqual(t, downloadDir, testTree)
}

func TestRunRemoteEncryptNamesUploadDecryptDownload(t *testing.T) {
	srv, err := testsshd.Start("testuser", "testpass")
	if err != nil {
		t.Fatalf("start test sshd: %v", err)
	}
	defer srv.Close()

	local := efs.NewLocal()
	localRoot := t.TempDir()
	srcDir := filepath.Join(localRoot, "src")
	buildTree(t, srcDir)

	remoteRoot := t.TempDir()
	remoteDirPath := filepath.Join(remoteRoot, "uploaded-encrypted-names")
	password := []byte("remote name-hiding round trip password")

	remoteDst, cleanup := remoteEndpoint(t, srv, remoteDirPath)
	defer cleanup()

	err = Run(Endpoint{FS: local, Path: srcDir}, remoteDst, Options{
		Recursive:    true,
		Encrypt:      true,
		EncryptNames: true,
		Suite:        cipher.AES128GCM,
		Password:     password,
	})
	if err != nil {
		t.Fatalf("encrypted upload Run: %v", err)
	}

	// None of the remote files should be named after the originals.
	origNames := map[string]bool{}
	for rel := range testTree {
		origNames[filepath.Base(rel)] = true
	}
	err = filepath.Walk(remoteDirPath, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !info.IsDir() && origNames[info.Name()] {
			t.Fatalf("remote file %s uses an original base name; names were not obfuscated over the wire", info.Name())
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk remote dir: %v", err)
	}
	firstNames := encryptedDataPaths(t, remoteDirPath)
	updated := "updated over sftp\n"
	if err := os.WriteFile(filepath.Join(srcDir, "a.txt"), []byte(updated), 0o600); err != nil {
		t.Fatalf("update local source: %v", err)
	}
	if err := Run(Endpoint{FS: local, Path: srcDir}, remoteDst, Options{
		Recursive:    true,
		Encrypt:      true,
		EncryptNames: true,
		Suite:        cipher.AES128GCM,
		Password:     password,
	}); err != nil {
		t.Fatalf("repeated encrypted upload Run: %v", err)
	}
	secondNames := encryptedDataPaths(t, remoteDirPath)
	if len(secondNames) != len(firstNames) {
		t.Fatalf("repeated upload has %d data files, first had %d", len(secondNames), len(firstNames))
	}
	for name := range firstNames {
		if !secondNames[name] {
			t.Fatalf("remote opaque name %q changed on repeated upload", name)
		}
	}

	remoteSrc, cleanup2 := remoteEndpoint(t, srv, remoteDirPath)
	defer cleanup2()

	downloadDir := filepath.Join(localRoot, "downloaded-decrypted-names")
	err = Run(remoteSrc, Endpoint{FS: local, Path: downloadDir}, Options{
		Recursive: true,
		Decrypt:   true,
		Password:  password,
	})
	if err != nil {
		t.Fatalf("decrypted download Run: %v", err)
	}
	want := make(map[string]string, len(testTree))
	for path, content := range testTree {
		want[path] = content
	}
	want["a.txt"] = updated
	requireTreeEqual(t, downloadDir, want)
}

func TestRunRemoteWrongHostKeyRejected(t *testing.T) {
	srv, err := testsshd.Start("testuser", "testpass")
	if err != nil {
		t.Fatalf("start test sshd: %v", err)
	}
	defer srv.Close()

	host, portStr, err := net.SplitHostPort(srv.Addr)
	if err != nil {
		t.Fatalf("split host/port: %v", err)
	}
	port, _ := strconv.Atoi(portStr)

	otherSrv, err := testsshd.Start("testuser", "testpass")
	if err != nil {
		t.Fatalf("start second test sshd: %v", err)
	}
	defer otherSrv.Close()

	// Pin the *wrong* host key (from a different server) and confirm
	// the connection is refused, proving host key verification is
	// actually enforced rather than silently accepting anything.
	_, err = sshclient.Connect(sshclient.Options{
		User:            srv.User,
		Host:            host,
		Port:            port,
		Password:        srv.Password,
		HostKeyCallback: ssh.FixedHostKey(otherSrv.HostKey),
	})
	if err == nil {
		t.Fatal("expected connection with mismatched host key to fail, got nil error")
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func requireFileContent(t *testing.T, path, want string) {
	t.Helper()
	got := readFile(t, path)
	if got != want {
		t.Fatalf("file %s = %q, want %q", path, got, want)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}
