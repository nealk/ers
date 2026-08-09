// Package cipher implements streaming, password-based authenticated
// encryption used by ers to protect files in transit and at rest.
//
// File format (all integers big-endian):
//
//	4 bytes  magic   "ERS1"
//	1 byte   version and flags (low 7 bits: 1 = plain, 2 = original
//	                         filename embedded; high bit: gzip compressed)
//	1 byte   suite id
//	16 bytes scrypt salt
//	1 byte   scrypt log2(N)
//	1 byte   scrypt r
//	1 byte   scrypt p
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
package cipher

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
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
	Magic = "ERS1"
	// VersionPlain is the original container format: no embedded name.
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
	HeaderSize        = len(Magic) + 1 + 1 + SaltSize + 3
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

	// Bounds for parameters read from an untrusted container header. These
	// allow stronger future settings without permitting a hostile file to
	// force impractical memory or CPU use before authentication succeeds.
	maxScryptLogN   = 20
	maxScryptR      = 32
	maxScryptP      = 16
	maxScryptMemory = 128 << 20
)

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

// deriveKey derives an AEAD key from password and salt using scrypt.
func deriveKey(suite Suite, password []byte, salt []byte, logN, r, p int) ([]byte, error) {
	if suite.keySize() == 0 {
		return nil, fmt.Errorf("unsupported cipher suite %d", suite)
	}
	if logN < 1 || logN > maxScryptLogN || r < 1 || r > maxScryptR || p < 1 || p > maxScryptP {
		return nil, fmt.Errorf("unsupported scrypt parameters")
	}
	memory := uint64(128) * uint64(1<<uint(logN)) * uint64(r)
	if memory > maxScryptMemory {
		return nil, fmt.Errorf("scrypt parameters require too much memory")
	}
	n := 1 << uint(logN)
	return scrypt.Key(password, salt, n, r, p, suite.keySize())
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
