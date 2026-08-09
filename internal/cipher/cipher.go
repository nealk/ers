// Package cipher implements streaming, password-based authenticated
// encryption used by ers to protect files in transit and at rest.
//
// File format (all integers big-endian):
//
//	4 bytes  magic   "ERS2"
//	1 byte   version and flags (low 7 bits: 1 = plain, 2 = original
//	                         filename embedded; high bit: gzip compressed)
//	1 byte   suite id
//	16 bytes scrypt salt
//	1 byte   scrypt log2(N)
//	1 byte   scrypt r
//	1 byte   scrypt p
//	32 bytes key commitment
//	...      if version == 2, an embedded-name block:
//	           2 bytes  ciphertext length (including AEAD tag)
//	           N bytes  ciphertext of the original file's base name,
//	                    sealed with the name-blob nonce (see below)
//	...      sequence of chunks, each:
//	           4 bytes  ciphertext length (including AEAD tag)
//	           N bytes  ciphertext
//
// Each content chunk is sealed with a 12-byte nonce built from an
// 11-byte big-endian chunk counter followed by a 1-byte "final chunk"
// flag (0x00, or 0x01 for the last chunk). The embedded-name block (if
// present) is sealed with a dedicated nonce that can never collide with
// a content chunk's nonce (see nameBlobNonce). Because the AEAD key is
// derived fresh per file via a random salt, and nonces are never reused
// for a given key, this is safe. The final-chunk flag binds the last
// ciphertext chunk to being the actual end of the stream, which
// prevents truncation attacks (STREAM construction, as used by
// age/saltpack/Tink).
//
// # Key derivation
//
// Keys are derived in two steps. scrypt turns the password and the
// per-file random salt into a 32-byte master secret; HKDF-SHA256 then
// expands that master secret into an AEAD key and a key commitment, with
// the suite id and the version/flags byte bound into the HKDF info
// string.
//
// The HKDF step exists for domain separation. scrypt, like PBKDF2,
// returns short outputs that are prefixes of longer ones, so deriving the
// AEAD key straight from scrypt would make the AES-128 key a prefix of
// the AES-256 key and the ChaCha20-Poly1305 key byte-identical to the
// AES-256 key. Binding the suite into the info string makes each suite's
// key independent of the others.
//
// The commitment makes the container key-committing. AES-GCM and
// ChaCha20-Poly1305 are not committing on their own: without a
// commitment, whoever chooses the password can craft a single container
// that decrypts successfully under two different passwords, producing two
// different plaintexts (and, with an embedded name, two different file
// names). Checking the commitment first rules that out.
//
// Deriving from the version/flags and suite bytes also makes the
// otherwise-plaintext header self-authenticating: altering any header
// field changes the salt, the scrypt cost, or the HKDF info, so key
// derivation diverges and the commitment check fails before any AEAD tag
// is verified.
package cipher

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/scrypt"
)

// Suite identifies an authenticated encryption algorithm.
type Suite byte

const (
	AES128GCM        Suite = 1
	AES256GCM        Suite = 2
	ChaCha20Poly1305 Suite = 3
)

// Magic bytes and header layout constants.
const (
	Magic = "ERS2"
	// LegacyMagic identifies the original ERS1 container, which derived the
	// AEAD key straight from scrypt and carried no key commitment. Such
	// files are still readable, but only when the caller opts in: a
	// container that could name its own format would otherwise be able to
	// opt out of the commitment check simply by claiming to be ERS1.
	LegacyMagic = "ERS1"
	// VersionPlain is the container variant with no embedded name.
	VersionPlain = 1
	// VersionNamed additionally embeds the original file's base name,
	// encrypted, immediately after the fixed header fields below.
	VersionNamed = 2
	// versionCompressed marks content chunks that contain a gzip stream.
	// It is combined with VersionPlain or VersionNamed, preserving the
	// original format variants while leaving room for future flags.
	versionCompressed = 1 << 7
	SaltSize          = 16
	NonceSize         = 12
	// CommitmentSize is the length of the key commitment stored in the
	// header and recomputed on decrypt.
	CommitmentSize = 32
	HeaderSize     = len(Magic) + 1 + 1 + SaltSize + 3 + CommitmentSize
	// legacyHeaderSize is the ERS1 header: the same fields minus the
	// commitment.
	legacyHeaderSize = len(LegacyMagic) + 1 + 1 + SaltSize + 3
	// ChunkSize is the plaintext size of each encrypted chunk.
	ChunkSize = 1 << 20 // 1 MiB
	// MaxNameLen is the largest original file name ers will embed. The
	// embedded-name length field includes the 16-byte AEAD authentication tag.
	MaxNameLen = 1<<16 - 1 - 16
)

// scrypt cost parameters. N is stored as log2(N) in the file header so
// future versions of ers can tune cost without breaking the format.
const (
	scryptLogN = 15 // N = 32768
	scryptR    = 8
	scryptP    = 1

	// masterKeySize is the length of the scrypt output that HKDF expands.
	// It matches SHA-256's output length, as HKDF-Expand expects.
	masterKeySize = 32

	// Bounds for parameters read from an untrusted container header. These
	// allow stronger future settings without permitting a hostile file to
	// force impractical memory or CPU use before the commitment is checked.
	maxScryptLogN = 20
	maxScryptR    = 32
	maxScryptP    = 16

	// The per-dimension limits above are not sufficient on their own:
	// logN=20, r=1, p=16 satisfies all three yet costs roughly 95x the
	// honest default in CPU and 4x in memory. maxScryptMemory and
	// maxScryptWorkFactor bound the product instead, capping what a hostile
	// container can demand at twice the memory and four times the CPU of a
	// file ers writes itself, while still leaving headroom to raise the
	// defaults in a future release.
	maxScryptMemory     = 64 << 20
	maxScryptWorkFactor = 4
	// defaultScryptWork is the N*r*p product of the parameters ers writes.
	defaultScryptWork = (1 << scryptLogN) * scryptR * scryptP
)

// errAuth is the single error reported for every authentication failure,
// so that a wrong password, a corrupted file, and a forged commitment are
// indistinguishable to a caller.
var errAuth = errors.New("decryption failed (wrong password or corrupted/truncated data)")

// ErrLegacyFormat is returned when a container uses the ERS1 format and
// the caller has not opted in to reading it.
var ErrLegacyFormat = errors.New("legacy ERS1 container format (no key commitment)")

// ParseSuite maps a --cypher flag value to a Suite.
func ParseSuite(name string) (Suite, error) {
	switch name {
	case "aes128", "aes128-gcm":
		return AES128GCM, nil
	case "aes256", "aes256-gcm":
		return AES256GCM, nil
	case "chacha20", "chacha20-poly1305":
		return ChaCha20Poly1305, nil
	default:
		return 0, fmt.Errorf("unknown cipher %q (supported: aes128, aes256, chacha20)", name)
	}
}

func (s Suite) String() string {
	switch s {
	case AES128GCM:
		return "aes128-gcm"
	case AES256GCM:
		return "aes256-gcm"
	case ChaCha20Poly1305:
		return "chacha20-poly1305"
	default:
		return fmt.Sprintf("suite(%d)", byte(s))
	}
}

func (s Suite) keySize() int {
	switch s {
	case AES128GCM:
		return 16
	case AES256GCM:
		return 32
	case ChaCha20Poly1305:
		return chacha20poly1305.KeySize
	default:
		return 0
	}
}

func (s Suite) newAEAD(key []byte) (cipher.AEAD, error) {
	switch s {
	case AES128GCM, AES256GCM:
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(block)
	case ChaCha20Poly1305:
		return chacha20poly1305.New(key)
	default:
		return nil, fmt.Errorf("unsupported cipher suite %d", s)
	}
}

// checkScryptParams validates cost parameters read from an untrusted
// header, bounding both memory and total work before any of it is spent.
func checkScryptParams(logN, r, p int) error {
	if logN < 1 || logN > maxScryptLogN || r < 1 || r > maxScryptR || p < 1 || p > maxScryptP {
		return errors.New("unsupported scrypt parameters")
	}
	n := uint64(1) << uint(logN)
	if 128*n*uint64(r) > maxScryptMemory {
		return errors.New("scrypt parameters require too much memory")
	}
	if n*uint64(r)*uint64(p) > maxScryptWorkFactor*defaultScryptWork {
		return errors.New("scrypt parameters require too much work")
	}
	return nil
}

// deriveMaster runs scrypt to produce the per-file master secret that
// deriveKeys expands.
func deriveMaster(password, salt []byte, logN, r, p int) ([]byte, error) {
	if err := checkScryptParams(logN, r, p); err != nil {
		return nil, err
	}
	return scrypt.Key(password, salt, 1<<uint(logN), r, p, masterKeySize)
}

// deriveKeys expands the master secret into the AEAD key and the key
// commitment for one container. The suite id and the version/flags byte
// are bound into the HKDF info, so no two header variants ever share a
// key and the two outputs are independent of each other.
func deriveKeys(suite Suite, versionAndFlags byte, password, salt []byte, logN, r, p int) (key, commitment []byte, err error) {
	keySize := suite.keySize()
	if keySize == 0 {
		return nil, nil, fmt.Errorf("unsupported cipher suite %d", suite)
	}
	master, err := deriveMaster(password, salt, logN, r, p)
	if err != nil {
		return nil, nil, err
	}
	defer clear(master)

	key, err = hkdf.Expand(sha256.New, master, kdfInfo("key", suite, versionAndFlags), keySize)
	if err != nil {
		return nil, nil, err
	}
	commitment, err = hkdf.Expand(sha256.New, master, kdfInfo("commit", suite, versionAndFlags), CommitmentSize)
	if err != nil {
		clear(key)
		return nil, nil, err
	}
	return key, commitment, nil
}

// kdfInfo builds the HKDF info string that separates one derived value
// from every other.
func kdfInfo(purpose string, suite Suite, versionAndFlags byte) string {
	return fmt.Sprintf("ers/v2 %s suite=%d flags=%d", purpose, byte(suite), versionAndFlags)
}

// deriveKeyLegacy reproduces the ERS1 derivation, taking the AEAD key
// straight from scrypt with no domain separation and no commitment. It
// exists solely so that containers written by earlier versions of ers
// stay readable; new containers never use it.
func deriveKeyLegacy(suite Suite, password, salt []byte, logN, r, p int) ([]byte, error) {
	keySize := suite.keySize()
	if keySize == 0 {
		return nil, fmt.Errorf("unsupported cipher suite %d", suite)
	}
	if err := checkScryptParams(logN, r, p); err != nil {
		return nil, err
	}
	return scrypt.Key(password, salt, 1<<uint(logN), r, p, keySize)
}

func randomSalt() ([]byte, error) {
	salt := make([]byte, SaltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	return salt, nil
}

// chunkNonce builds the 12-byte nonce for chunk index counter, marking
// it as the final chunk when final is true.
func chunkNonce(counter uint64, final bool) [NonceSize]byte {
	var nonce [NonceSize]byte
	// 11 bytes of big-endian counter (bytes 0..10), 1 byte final flag.
	for i := 0; i < 11; i++ {
		shift := uint(8 * (10 - i))
		nonce[i] = byte(counter >> shift)
	}
	if final {
		nonce[11] = 1
	}
	return nonce
}

// nameBlobNonce returns the fixed nonce used to seal the embedded
// original-name block, if present. Content chunk nonces (chunkNonce)
// only ever set the final byte to 0 or 1, so using 2 here guarantees
// this nonce is never reused for the same key by a content chunk.
func nameBlobNonce() [NonceSize]byte {
	var nonce [NonceSize]byte
	nonce[11] = 2
	return nonce
}
