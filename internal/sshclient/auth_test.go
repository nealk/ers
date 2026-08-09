package sshclient

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/kevinburke/ssh_config"
	"golang.org/x/crypto/ssh"
)

// generateTestRSAKeyPEM returns a freshly generated RSA private key
// encoded as a classic PEM block that ssh.ParsePrivateKey can read,
// along with its ssh.PublicKey for comparison.
func generateTestRSAKeyPEM(t *testing.T) ([]byte, ssh.PublicKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	der := x509.MarshalPKCS1PrivateKey(key)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: der})

	pub, err := ssh.NewPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("derive public key: %v", err)
	}
	return pemBytes, pub
}

func TestIdentityFileSignersUsesConfiguredKeyOnly(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir .ssh: %v", err)
	}

	// A default-named key that must NOT be tried, since the host has
	// an explicit IdentityFile configured.
	defaultKeyPEM, _ := generateTestRSAKeyPEM(t)
	if err := os.WriteFile(filepath.Join(sshDir, "id_rsa"), defaultKeyPEM, 0o600); err != nil {
		t.Fatalf("write default key: %v", err)
	}

	// The key actually configured for this host.
	customKeyPEM, customPub := generateTestRSAKeyPEM(t)
	customKeyPath := filepath.Join(home, "custom_key")
	if err := os.WriteFile(customKeyPath, customKeyPEM, 0o600); err != nil {
		t.Fatalf("write custom key: %v", err)
	}

	cfgText := "Host myserver\n  IdentityFile ~/custom_key\n"
	cfg, err := ssh_config.Decode(strings.NewReader(cfgText))
	if err != nil {
		t.Fatalf("decode ssh config: %v", err)
	}

	signers := identityFileSigners(cfg, "myserver", Options{Out: io.Discard})
	if len(signers) != 1 {
		t.Fatalf("got %d signers, want exactly 1 (the configured IdentityFile, not the default id_rsa too)", len(signers))
	}
	if !bytes.Equal(signers[0].PublicKey().Marshal(), customPub.Marshal()) {
		t.Fatal("signer does not match the configured IdentityFile's key")
	}
}

func TestIdentityFileSignersFallsBackToDefaultsWhenUnconfigured(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir .ssh: %v", err)
	}

	defaultKeyPEM, defaultPub := generateTestRSAKeyPEM(t)
	if err := os.WriteFile(filepath.Join(sshDir, "id_rsa"), defaultKeyPEM, 0o600); err != nil {
		t.Fatalf("write default key: %v", err)
	}

	// No matching Host block / no config at all for this host.
	cfg, err := ssh_config.Decode(strings.NewReader(""))
	if err != nil {
		t.Fatalf("decode ssh config: %v", err)
	}

	signers := identityFileSigners(cfg, "myserver", Options{Out: io.Discard})
	if len(signers) != 1 {
		t.Fatalf("got %d signers, want exactly 1 (the default id_rsa)", len(signers))
	}
	if !bytes.Equal(signers[0].PublicKey().Marshal(), defaultPub.Marshal()) {
		t.Fatal("signer does not match the default id_rsa key")
	}
}

func TestIdentityFileSignersRejectsOpenPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not expose POSIX private-key permission bits")
	}

	home := t.TempDir()
	t.Setenv("HOME", home)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir .ssh: %v", err)
	}

	keyPEM, _ := generateTestRSAKeyPEM(t)
	keyPath := filepath.Join(sshDir, "id_rsa")
	if err := os.WriteFile(keyPath, keyPEM, 0o644); err != nil {
		t.Fatalf("write key: %v", err)
	}

	signers := identityFileSigners(nil, "myserver", Options{Out: io.Discard})
	if len(signers) != 0 {
		t.Fatalf("got %d signers, want no signer for an open private key", len(signers))
	}
}

func TestBuildAuthMethodsCombinesAgentAndIdentitySigners(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	keyPEM, _ := generateTestRSAKeyPEM(t)
	keyPath := filepath.Join(home, "configured_key")
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write configured key: %v", err)
	}
	configured, err := ssh_config.Decode(strings.NewReader("Host example\n  IdentityFile ~/configured_key\n"))
	if err != nil {
		t.Fatalf("decode config: %v", err)
	}

	agentPEM, _ := generateTestRSAKeyPEM(t)
	agentSigner, err := ssh.ParsePrivateKey(agentPEM)
	if err != nil {
		t.Fatalf("parse agent key: %v", err)
	}
	original := findAgentSigners
	findAgentSigners = func() []ssh.Signer { return []ssh.Signer{agentSigner} }
	t.Cleanup(func() { findAgentSigners = original })

	methods := buildAuthMethods(configured, "example", "user", Options{Out: io.Discard, In: os.Stdin})
	if len(methods) != 3 {
		t.Fatalf("got %d authentication methods, want one combined publickey method plus password and keyboard-interactive", len(methods))
	}
}
