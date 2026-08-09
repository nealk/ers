package cipher

import (
	"bytes"
	"encoding/binary"
	"io"
	"strings"
	"testing"
)

func TestEncryptDecryptRoundTrip(t *testing.T) {
	sizes := []int{0, 1, 100, ChunkSize - 1, ChunkSize, ChunkSize + 1, ChunkSize*2 + 12345}
	suites := []Suite{AES128GCM, AES256GCM, ChaCha20Poly1305}

	for _, suite := range suites {
		for _, size := range sizes {
			plaintext := make([]byte, size)
			for i := range plaintext {
				plaintext[i] = byte(i)
			}

			var encrypted bytes.Buffer
			if err := Encrypt(&encrypted, bytes.NewReader(plaintext), suite, []byte("correct horse battery staple"), "", false); err != nil {
				t.Fatalf("suite=%v size=%d: Encrypt: %v", suite, size, err)
			}

			var decrypted bytes.Buffer
			if _, err := Decrypt(&decrypted, bytes.NewReader(encrypted.Bytes()), []byte("correct horse battery staple"), DecryptOptions{}); err != nil {
				t.Fatalf("suite=%v size=%d: Decrypt: %v", suite, size, err)
			}

			if !bytes.Equal(decrypted.Bytes(), plaintext) {
				t.Fatalf("suite=%v size=%d: roundtrip mismatch", suite, size)
			}
		}
	}
}

func TestEncryptDecryptCompressedRoundTrip(t *testing.T) {
	plaintext := bytes.Repeat([]byte("compressible content\n"), 10000)
	suites := []Suite{AES128GCM, AES256GCM, ChaCha20Poly1305}

	for _, suite := range suites {
		var encrypted bytes.Buffer
		if err := Encrypt(&encrypted, bytes.NewReader(plaintext), suite, []byte("correct horse battery staple"), "secret.txt", true); err != nil {
			t.Fatalf("suite=%v: Encrypt: %v", suite, err)
		}
		if got := encrypted.Bytes()[len(Magic)]; got != VersionNamed|versionCompressed {
			t.Fatalf("suite=%v: header version = %d, want %d", suite, got, VersionNamed|versionCompressed)
		}

		var decrypted bytes.Buffer
		name, err := Decrypt(&decrypted, bytes.NewReader(encrypted.Bytes()), []byte("correct horse battery staple"), DecryptOptions{})
		if err != nil {
			t.Fatalf("suite=%v: Decrypt: %v", suite, err)
		}
		if name != "secret.txt" {
			t.Fatalf("suite=%v: recovered name = %q, want secret.txt", suite, name)
		}
		if !bytes.Equal(decrypted.Bytes(), plaintext) {
			t.Fatalf("suite=%v: compressed roundtrip mismatch", suite)
		}
	}
}

func TestDecryptRejectsTamperedCompressionFlag(t *testing.T) {
	var encrypted bytes.Buffer
	if err := Encrypt(&encrypted, bytes.NewReader([]byte("compressible content")), AES256GCM, []byte("pw"), "", true); err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	tampered := append([]byte(nil), encrypted.Bytes()...)
	tampered[len(Magic)] &^= versionCompressed

	if _, err := Decrypt(io.Discard, bytes.NewReader(tampered), []byte("pw"), DecryptOptions{}); err == nil {
		t.Fatal("expected tampered compression flag to be rejected")
	}
}

func TestDecryptWrongPassword(t *testing.T) {
	var encrypted bytes.Buffer
	if err := Encrypt(&encrypted, bytes.NewReader([]byte("hello world")), AES256GCM, []byte("right"), "", false); err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	var out bytes.Buffer
	_, err := Decrypt(&out, bytes.NewReader(encrypted.Bytes()), []byte("wrong"), DecryptOptions{})
	if err == nil {
		t.Fatal("expected error decrypting with wrong password, got nil")
	}
}

func TestDecryptTruncationDetected(t *testing.T) {
	plaintext := make([]byte, ChunkSize+1000) // forces 2 chunks
	var encrypted bytes.Buffer
	if err := Encrypt(&encrypted, bytes.NewReader(plaintext), AES256GCM, []byte("pw"), "", false); err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	// Truncate to drop the final chunk.
	truncated := encrypted.Bytes()[:HeaderSize+4+ChunkSize+16]

	var out bytes.Buffer
	_, err := Decrypt(&out, bytes.NewReader(truncated), []byte("pw"), DecryptOptions{})
	if err == nil {
		t.Fatal("expected truncation to be detected, got nil error")
	}
}

func TestDecryptAppendedGarbageDetected(t *testing.T) {
	var encrypted bytes.Buffer
	if err := Encrypt(&encrypted, bytes.NewReader([]byte("hello world")), AES256GCM, []byte("pw"), "", false); err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	tampered := append(encrypted.Bytes(), 0, 0, 0, 4, 1, 2, 3, 4)

	var out bytes.Buffer
	_, err := Decrypt(&out, bytes.NewReader(tampered), []byte("pw"), DecryptOptions{})
	if err == nil {
		t.Fatal("expected appended garbage to be detected, got nil error")
	}
}

func TestEncryptDecryptEmbeddedName(t *testing.T) {
	var encrypted bytes.Buffer
	if err := Encrypt(&encrypted, bytes.NewReader([]byte("hello world")), AES256GCM, []byte("pw"), "secret-plans.pdf", false); err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	var out bytes.Buffer
	name, err := Decrypt(&out, bytes.NewReader(encrypted.Bytes()), []byte("pw"), DecryptOptions{})
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if name != "secret-plans.pdf" {
		t.Fatalf("got recovered name %q, want %q", name, "secret-plans.pdf")
	}
	if out.String() != "hello world" {
		t.Fatalf("got content %q, want %q", out.String(), "hello world")
	}
}

func TestDecryptNoEmbeddedNameReturnsEmpty(t *testing.T) {
	var encrypted bytes.Buffer
	if err := Encrypt(&encrypted, bytes.NewReader([]byte("hello world")), AES256GCM, []byte("pw"), "", false); err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	var out bytes.Buffer
	name, err := Decrypt(&out, bytes.NewReader(encrypted.Bytes()), []byte("pw"), DecryptOptions{})
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if name != "" {
		t.Fatalf("got recovered name %q, want empty", name)
	}
}

func TestDecryptEmbeddedNameWrongPasswordFails(t *testing.T) {
	var encrypted bytes.Buffer
	if err := Encrypt(&encrypted, bytes.NewReader([]byte("hello world")), AES256GCM, []byte("right"), "secret.txt", false); err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	var out bytes.Buffer
	if _, err := Decrypt(&out, bytes.NewReader(encrypted.Bytes()), []byte("wrong"), DecryptOptions{}); err == nil {
		t.Fatal("expected error decrypting embedded name with wrong password, got nil")
	}
}

func TestDecryptRejectsExcessiveScryptCostBeforeKDF(t *testing.T) {
	var encrypted bytes.Buffer
	if err := Encrypt(&encrypted, bytes.NewReader([]byte("payload")), AES256GCM, []byte("pw"), "", false); err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	tampered := append([]byte(nil), encrypted.Bytes()...)
	paramsOffset := len(Magic) + 1 + 1 + SaltSize
	tampered[paramsOffset] = maxScryptLogN
	tampered[paramsOffset+1] = maxScryptR

	_, err := Decrypt(io.Discard, bytes.NewReader(tampered), []byte("pw"), DecryptOptions{})
	if err == nil || !strings.Contains(err.Error(), "too much memory") {
		t.Fatalf("Decrypt error = %v, want excessive-memory rejection", err)
	}
}

func TestDecryptRejectsOversizedChunkBeforeAllocation(t *testing.T) {
	var encrypted bytes.Buffer
	if err := Encrypt(&encrypted, bytes.NewReader([]byte("payload")), AES256GCM, []byte("pw"), "", false); err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	tampered := append([]byte(nil), encrypted.Bytes()...)
	binary.BigEndian.PutUint32(tampered[HeaderSize:], ^uint32(0))

	_, err := Decrypt(io.Discard, bytes.NewReader(tampered), []byte("pw"), DecryptOptions{})
	if err == nil || !strings.Contains(err.Error(), "invalid encrypted chunk length") {
		t.Fatalf("Decrypt error = %v, want invalid-chunk rejection", err)
	}
}

func TestParseSuite(t *testing.T) {
	cases := map[string]Suite{
		"aes128":   AES128GCM,
		"aes256":   AES256GCM,
		"chacha20": ChaCha20Poly1305,
	}
	for name, want := range cases {
		got, err := ParseSuite(name)
		if err != nil {
			t.Fatalf("ParseSuite(%q): %v", name, err)
		}
		if got != want {
			t.Fatalf("ParseSuite(%q) = %v, want %v", name, got, want)
		}
	}

	if _, err := ParseSuite("des"); err == nil {
		t.Fatal("expected error for unsupported cipher name")
	}
}
