package sshclient

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

const testHostAddr = "127.0.0.1:22"

func testRemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 22}
}

func newTestHostKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	return signer.PublicKey()
}

// newTestCallback points $HOME at a scratch directory holding the given
// known_hosts contents, and returns the callback plus the answer supplied
// to any trust-on-first-use prompt.
func newTestCallback(t *testing.T, knownHosts, promptAnswer string) (ssh.HostKeyCallback, *bytes.Buffer) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir .ssh: %v", err)
	}
	if knownHosts != "" {
		if err := os.WriteFile(filepath.Join(sshDir, "known_hosts"), []byte(knownHosts), 0o600); err != nil {
			t.Fatalf("write known_hosts: %v", err)
		}
	}

	inPath := filepath.Join(home, "stdin")
	if err := os.WriteFile(inPath, []byte(promptAnswer), 0o600); err != nil {
		t.Fatalf("write stdin: %v", err)
	}
	in, err := os.Open(inPath)
	if err != nil {
		t.Fatalf("open stdin: %v", err)
	}
	t.Cleanup(func() { in.Close() })

	out := &bytes.Buffer{}
	cb, err := hostKeyCallback(out, in)
	if err != nil {
		t.Fatalf("hostKeyCallback: %v", err)
	}
	return cb, out
}

// A key marked @revoked must be refused outright. knownhosts reports this
// as *RevokedError, which is not a *KeyError, so a callback that only
// inspects KeyError treats a revoked key as an unknown host and offers to
// trust it.
func TestRevokedHostKeyIsRefusedNotPrompted(t *testing.T) {
	key := newTestHostKey(t)
	line := "@revoked " + knownhosts.Line([]string{testHostAddr}, key) + "\n"
	cb, out := newTestCallback(t, line, "yes\n")

	err := cb(testHostAddr, testRemoteAddr(), key)
	if err == nil {
		t.Fatal("revoked host key was accepted")
	}
	if !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("err = %v, want it to name the revocation", err)
	}
	if strings.Contains(out.String(), "authenticity of host") {
		t.Fatalf("revoked key triggered a trust prompt: %q", out.String())
	}
}

// A known host whose key changed stays refused.
func TestChangedHostKeyIsRefused(t *testing.T) {
	oldKey := newTestHostKey(t)
	newKey := newTestHostKey(t)
	line := knownhosts.Line([]string{testHostAddr}, oldKey) + "\n"
	cb, _ := newTestCallback(t, line, "yes\n")

	err := cb(testHostAddr, testRemoteAddr(), newKey)
	if err == nil {
		t.Fatal("changed host key was accepted")
	}
	if !strings.Contains(err.Error(), "IDENTIFICATION HAS CHANGED") {
		t.Fatalf("err = %v, want a host-identification-changed refusal", err)
	}
}

// A known_hosts file that cannot be interpreted means no verification
// happened, so it must not fall through to a trust prompt.
func TestUnparseableKnownHostsIsRefused(t *testing.T) {
	key := newTestHostKey(t)
	cb, out := newTestCallback(t, knownhosts.Line([]string{testHostAddr}, key)+"\n", "yes\n")

	// A remote address the knownhosts checker cannot split into host and
	// port produces a plain error rather than a *KeyError.
	err := cb(testHostAddr, &net.UnixAddr{Name: "/tmp/not-a-tcp-addr", Net: "unix"}, key)
	if err == nil {
		t.Fatal("unverifiable host key was accepted")
	}
	if strings.Contains(out.String(), "authenticity of host") {
		t.Fatalf("unverifiable key triggered a trust prompt: %q", out.String())
	}
}

// Trust-on-first-use still works for a genuinely unknown host, and the
// accepted key is persisted.
func TestUnknownHostStillPromptsAndPersists(t *testing.T) {
	key := newTestHostKey(t)
	cb, out := newTestCallback(t, "", "yes\n")

	if err := cb(testHostAddr, testRemoteAddr(), key); err != nil {
		t.Fatalf("unknown host with an affirmative answer: %v", err)
	}
	if !strings.Contains(out.String(), "authenticity of host") {
		t.Fatalf("expected a trust prompt, got %q", out.String())
	}

	saved, err := os.ReadFile(filepath.Join(os.Getenv("HOME"), ".ssh", "known_hosts"))
	if err != nil {
		t.Fatalf("read known_hosts: %v", err)
	}
	if !strings.Contains(string(saved), string(ssh.MarshalAuthorizedKey(key))[:40]) {
		t.Fatal("accepted host key was not persisted")
	}
}

// Declining the prompt refuses the connection.
func TestUnknownHostDeclinedIsRefused(t *testing.T) {
	key := newTestHostKey(t)
	cb, _ := newTestCallback(t, "", "no\n")

	if err := cb(testHostAddr, testRemoteAddr(), key); err == nil {
		t.Fatal("declined host key was accepted")
	}
}
