// Package cipher implements streaming, password-based authenticated
// encryption used by ers to protect files in transit and at rest.
//
// File format (all integers big-endian):
//
//	4 bytes  magic   "ERS1"
//	1 byte   version (currently 1)
//	1 byte   suite id
//	16 bytes scrypt salt
//	1 byte   scrypt log2(N)
//	1 byte   scrypt r
//	1 byte   scrypt p
//	...      sequence of chunks, each:
//	           4 bytes  ciphertext length (including AEAD tag)
//	           N bytes  ciphertext
//
// Each chunk is sealed with a 12-byte nonce built from an 11-byte
// big-endian chunk counter followed by a 1-byte "final chunk" flag
// (0x00, or 0x01 for the last chunk). Because the AEAD key is derived
// fresh per file via a random salt, and the counter+flag pair is never
// reused for a given key, nonces are never reused. The final-chunk flag
// binds the last ciphertext chunk to being the actual end of the
// stream, which prevents truncation attacks (STREAM construction, as
// used by age/saltpack/Tink).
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
	Magic      = "ERS1"
	Version    = 1
	SaltSize   = 16
	NonceSize  = 12
	HeaderSize = len(Magic) + 1 + 1 + SaltSize + 3
	// ChunkSize is the plaintext size of each encrypted chunk.
	ChunkSize = 1 << 20 // 1 MiB
)

// scrypt cost parameters. N is stored as log2(N) in the file header so
// future versions of ers can tune cost without breaking the format.
const (
	scryptLogN = 15 // N = 32768
	scryptR    = 8
	scryptP    = 1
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
