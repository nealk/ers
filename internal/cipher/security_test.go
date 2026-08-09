package cipher

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"
)

// Suites must not share key material. scrypt, like PBKDF2, returns short
// outputs that are prefixes of longer ones, so deriving the AEAD key
// straight from it made the AES-128 key a prefix of the AES-256 key and
// the ChaCha20 key byte-identical to it. The HKDF step binds the suite id
// into the info string to break that relationship.
func TestSuiteKeysAreIndependent(t *testing.T) {
	password := []byte("correct horse battery staple")
	salt := bytes.Repeat([]byte{0xab}, SaltSize)
	flags := byte(VersionPlain)

	keys := map[Suite][]byte{}
	for _, suite := range []Suite{AES128GCM, AES256GCM, ChaCha20Poly1305} {
		key, _, err := deriveKeys(suite, flags, password, salt, scryptLogN, scryptR, scryptP)
		if err != nil {
			t.Fatalf("deriveKeys(%v): %v", suite, err)
		}
		keys[suite] = key
	}

	if bytes.Equal(keys[ChaCha20Poly1305], keys[AES256GCM]) {
		t.Error("chacha20 and aes256 derive an identical key")
	}
	if bytes.HasPrefix(keys[AES256GCM], keys[AES128GCM]) {
		t.Error("aes128 key is a prefix of the aes256 key")
	}
	for suite, key := range keys {
		if len(key) != suite.keySize() {
			t.Errorf("%v: key length = %d, want %d", suite, len(key), suite.keySize())
		}
	}
}

// The key and the commitment are expanded from the same master secret and
// must not leak each other.
func TestCommitmentIsIndependentOfKey(t *testing.T) {
	key, commitment, err := deriveKeys(AES256GCM, VersionPlain, []byte("pw"), bytes.Repeat([]byte{1}, SaltSize), scryptLogN, scryptR, scryptP)
	if err != nil {
		t.Fatalf("deriveKeys: %v", err)
	}
	if bytes.Equal(key, commitment) {
		t.Fatal("commitment equals the AEAD key")
	}
}

// The version/flags byte feeds the derivation, so two containers that
// differ only in their flags never share a key.
func TestFlagsAreBoundIntoDerivation(t *testing.T) {
	salt := bytes.Repeat([]byte{7}, SaltSize)
	plain, _, err := deriveKeys(AES256GCM, VersionPlain, []byte("pw"), salt, scryptLogN, scryptR, scryptP)
	if err != nil {
		t.Fatalf("deriveKeys: %v", err)
	}
	named, _, err := deriveKeys(AES256GCM, VersionNamed, []byte("pw"), salt, scryptLogN, scryptR, scryptP)
	if err != nil {
		t.Fatalf("deriveKeys: %v", err)
	}
	if bytes.Equal(plain, named) {
		t.Fatal("flags byte does not affect the derived key")
	}
}

// A hostile container picks its own scrypt cost, and that cost is paid
// before anything is authenticated. The per-dimension limits alone let
// logN=20/r=1/p=16 through, which costs ~95x the honest default.
func TestScryptCostIsBounded(t *testing.T) {
	if err := checkScryptParams(scryptLogN, scryptR, scryptP); err != nil {
		t.Fatalf("honest default parameters rejected: %v", err)
	}

	hostile := []struct {
		desc             string
		logN, r, p       int
		wantErrSubstring string
	}{
		{"max work amplification", 20, 1, 16, "too much"},
		{"max memory", 20, 32, 16, "too much memory"},
		{"high N, low r", 19, 1, 16, "too much"},
		{"low N, high r", 14, 32, 16, "too much"},
	}
	for _, tc := range hostile {
		err := checkScryptParams(tc.logN, tc.r, tc.p)
		if err == nil {
			t.Errorf("%s (logN=%d r=%d p=%d): accepted, want rejection", tc.desc, tc.logN, tc.r, tc.p)
			continue
		}
		if !strings.Contains(err.Error(), tc.wantErrSubstring) {
			t.Errorf("%s: err = %v, want it to mention %q", tc.desc, err, tc.wantErrSubstring)
		}
	}

	// Whatever is still permitted must stay within the advertised ceiling.
	for logN := 1; logN <= maxScryptLogN; logN++ {
		for r := 1; r <= maxScryptR; r++ {
			for p := 1; p <= maxScryptP; p++ {
				if checkScryptParams(logN, r, p) != nil {
					continue
				}
				n := uint64(1) << uint(logN)
				if work := n * uint64(r) * uint64(p); work > maxScryptWorkFactor*defaultScryptWork {
					t.Fatalf("logN=%d r=%d p=%d accepted with work %d, over the %dx ceiling", logN, r, p, work, maxScryptWorkFactor)
				}
				if mem := 128 * n * uint64(r); mem > maxScryptMemory {
					t.Fatalf("logN=%d r=%d p=%d accepted with %d bytes, over the memory ceiling", logN, r, p, mem)
				}
			}
		}
	}
}

// Every field of the plaintext header feeds key derivation, so any edit
// has to surface as an authentication failure rather than as altered
// output.
func TestHeaderTamperingRejected(t *testing.T) {
	password := []byte("hunter2")
	plaintext := bytes.Repeat([]byte("A"), 100)

	seal := func(t *testing.T, compress bool, name string) []byte {
		t.Helper()
		var buf bytes.Buffer
		if err := Encrypt(&buf, bytes.NewReader(plaintext), AES256GCM, password, name, compress); err != nil {
			t.Fatalf("Encrypt: %v", err)
		}
		return buf.Bytes()
	}

	commitmentOffset := len(Magic) + 1 + 1 + SaltSize + 3
	cases := []struct {
		desc   string
		build  func(t *testing.T) []byte
		mutate func(b []byte)
	}{
		{"suite aes256->chacha20", func(t *testing.T) []byte { return seal(t, false, "") }, func(b []byte) { b[5] = byte(ChaCha20Poly1305) }},
		{"suite aes256->aes128", func(t *testing.T) []byte { return seal(t, false, "") }, func(b []byte) { b[5] = byte(AES128GCM) }},
		{"set compressed flag", func(t *testing.T) []byte { return seal(t, false, "") }, func(b []byte) { b[4] |= versionCompressed }},
		{"clear compressed flag", func(t *testing.T) []byte { return seal(t, true, "") }, func(b []byte) { b[4] &^= versionCompressed }},
		{"plain->named", func(t *testing.T) []byte { return seal(t, false, "") }, func(b []byte) { b[4] = VersionNamed }},
		{"named->plain", func(t *testing.T) []byte { return seal(t, false, "secret.txt") }, func(b []byte) { b[4] = VersionPlain }},
		{"corrupt salt", func(t *testing.T) []byte { return seal(t, false, "") }, func(b []byte) { b[6] ^= 0xff }},
		{"corrupt commitment", func(t *testing.T) []byte { return seal(t, false, "") }, func(b []byte) { b[commitmentOffset] ^= 0xff }},
		{"downgrade magic to ERS1", func(t *testing.T) []byte { return seal(t, false, "") }, func(b []byte) { copy(b, LegacyMagic) }},
		{"scrypt logN raised", func(t *testing.T) []byte { return seal(t, false, "") }, func(b []byte) { b[22] = 19 }},
	}

	for _, tc := range cases {
		t.Run(tc.desc, func(t *testing.T) {
			container := tc.build(t)
			tc.mutate(container)
			var out bytes.Buffer
			name, err := Decrypt(&out, bytes.NewReader(container), password, DecryptOptions{AllowLegacy: true})
			if err == nil {
				t.Fatalf("tampered container accepted (name=%q, %d bytes recovered)", name, out.Len())
			}
			if out.Len() != 0 {
				t.Fatalf("tampered container produced %d bytes of output before failing", out.Len())
			}
		})
	}
}

// writeLegacyContainer produces an ERS1 container: the original layout,
// with the AEAD key taken straight from scrypt and no commitment.
func writeLegacyContainer(t *testing.T, suite Suite, password []byte, name string, plaintext []byte) []byte {
	t.Helper()
	salt := make([]byte, SaltSize)
	if _, err := rand.Read(salt); err != nil {
		t.Fatalf("salt: %v", err)
	}
	version := byte(VersionPlain)
	if name != "" {
		version = VersionNamed
	}

	var buf bytes.Buffer
	buf.WriteString(LegacyMagic)
	buf.WriteByte(version)
	buf.WriteByte(byte(suite))
	buf.Write(salt)
	buf.Write([]byte{scryptLogN, scryptR, scryptP})

	key, err := deriveKeyLegacy(suite, password, salt, scryptLogN, scryptR, scryptP)
	if err != nil {
		t.Fatalf("deriveKeyLegacy: %v", err)
	}
	aead, err := suite.newAEAD(key)
	if err != nil {
		t.Fatalf("newAEAD: %v", err)
	}
	if name != "" {
		nonce := nameBlobNonce()
		sealed := aead.Seal(nil, nonce[:], []byte(name), nil)
		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(sealed)))
		buf.Write(lenBuf[:])
		buf.Write(sealed)
	}
	if err := encryptChunks(&buf, bytes.NewReader(plaintext), aead); err != nil {
		t.Fatalf("encryptChunks: %v", err)
	}
	return buf.Bytes()
}

// ERS1 containers carry no commitment, so a container must not be able to
// select that weaker format for itself. Reading one is opt-in.
func TestLegacyContainerRequiresOptIn(t *testing.T) {
	password := []byte("pw")
	plaintext := []byte("legacy payload")
	container := writeLegacyContainer(t, AES256GCM, password, "old-name.txt", plaintext)

	var out bytes.Buffer
	if _, err := Decrypt(&out, bytes.NewReader(container), password, DecryptOptions{}); !errors.Is(err, ErrLegacyFormat) {
		t.Fatalf("Decrypt without opt-in: err = %v, want ErrLegacyFormat", err)
	}
	if out.Len() != 0 {
		t.Fatalf("refused container still produced %d bytes", out.Len())
	}

	out.Reset()
	name, err := Decrypt(&out, bytes.NewReader(container), password, DecryptOptions{AllowLegacy: true})
	if err != nil {
		t.Fatalf("Decrypt with opt-in: %v", err)
	}
	if name != "old-name.txt" {
		t.Fatalf("recovered name = %q, want old-name.txt", name)
	}
	if !bytes.Equal(out.Bytes(), plaintext) {
		t.Fatalf("legacy roundtrip mismatch: got %q", out.String())
	}
}

// A legacy container still has to be authentic; opting in relaxes the
// format check, not the password check.
func TestLegacyContainerWrongPasswordFails(t *testing.T) {
	container := writeLegacyContainer(t, AES256GCM, []byte("right"), "", []byte("payload"))
	if _, err := Decrypt(io.Discard, bytes.NewReader(container), []byte("wrong"), DecryptOptions{AllowLegacy: true}); err == nil {
		t.Fatal("legacy container accepted a wrong password")
	}
}

// New containers announce the new format.
func TestEncryptWritesCurrentMagic(t *testing.T) {
	var buf bytes.Buffer
	if err := Encrypt(&buf, bytes.NewReader([]byte("x")), AES256GCM, []byte("pw"), "", false); err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if got := string(buf.Bytes()[:len(Magic)]); got != Magic {
		t.Fatalf("magic = %q, want %q", got, Magic)
	}
	if buf.Len() < HeaderSize {
		t.Fatalf("container is %d bytes, shorter than the %d-byte header", buf.Len(), HeaderSize)
	}
}
