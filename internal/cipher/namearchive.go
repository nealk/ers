package cipher

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
)

// NameArchiveMagic identifies the metadata file that defines the stable,
// password-protected namespace used by --encrypt-names.
const NameArchiveMagic = "ERSA1"

// NameArchiveMetadataSize is the exact encoded size of name-archive metadata:
// magic, salt, scrypt parameters, and a key commitment.
const NameArchiveMetadataSize = len(NameArchiveMagic) + SaltSize + 3 + CommitmentSize

var errNameArchiveAuth = errors.New("name archive authentication failed (wrong password or corrupted metadata)")

// NewNameArchive creates metadata for a new name-hiding archive and derives
// its naming key. The metadata is public and must remain stable for the life of
// the archive; the returned key must be cleared by the caller.
func NewNameArchive(password []byte) (metadata, nameKey []byte, err error) {
	salt, err := randomSalt()
	if err != nil {
		return nil, nil, fmt.Errorf("generate archive salt: %w", err)
	}
	nameKey, commitment, err := deriveNameArchiveKeys(password, salt, scryptLogN, scryptR, scryptP)
	if err != nil {
		return nil, nil, err
	}
	metadata = make([]byte, 0, NameArchiveMetadataSize)
	metadata = append(metadata, NameArchiveMagic...)
	metadata = append(metadata, salt...)
	metadata = append(metadata, scryptLogN, scryptR, scryptP)
	metadata = append(metadata, commitment...)
	return metadata, nameKey, nil
}

// OpenNameArchive validates metadata with password and returns the stable
// naming key. The returned key must be cleared by the caller.
func OpenNameArchive(metadata, password []byte) ([]byte, error) {
	if len(metadata) != NameArchiveMetadataSize {
		return nil, fmt.Errorf("invalid name archive metadata length %d", len(metadata))
	}
	if string(metadata[:len(NameArchiveMagic)]) != NameArchiveMagic {
		return nil, errors.New("invalid name archive metadata magic")
	}
	off := len(NameArchiveMagic)
	salt := metadata[off : off+SaltSize]
	off += SaltSize
	logN, r, p := int(metadata[off]), int(metadata[off+1]), int(metadata[off+2])
	off += 3
	wantCommitment := metadata[off:]

	nameKey, commitment, err := deriveNameArchiveKeys(password, salt, logN, r, p)
	if err != nil {
		return nil, fmt.Errorf("derive name archive key: %w", err)
	}
	if subtle.ConstantTimeCompare(commitment, wantCommitment) != 1 {
		clear(nameKey)
		return nil, errNameArchiveAuth
	}
	return nameKey, nil
}

func deriveNameArchiveKeys(password, salt []byte, logN, r, p int) (nameKey, commitment []byte, err error) {
	master, err := deriveMaster(password, salt, logN, r, p)
	if err != nil {
		return nil, nil, err
	}
	defer clear(master)

	nameKey, err = hkdf.Expand(sha256.New, master, "ers/name-archive/v1 key", 32)
	if err != nil {
		return nil, nil, err
	}
	commitment, err = hkdf.Expand(sha256.New, master, "ers/name-archive/v1 commit", CommitmentSize)
	if err != nil {
		clear(nameKey)
		return nil, nil, err
	}
	return nameKey, commitment, nil
}

// ObfuscatedName returns a deterministic opaque file name for one canonical,
// slash-separated path relative to the archive root. HMAC prevents filename
// guessing without the password-derived archive key; using the complete path
// avoids exposing equal basenames in different directories.
func ObfuscatedName(nameKey []byte, relativePath string) (string, error) {
	if len(nameKey) != 32 {
		return "", errors.New("invalid name archive key")
	}
	if relativePath == "" {
		return "", errors.New("empty archive-relative path")
	}
	mac := hmac.New(sha256.New, nameKey)
	_, _ = mac.Write([]byte(relativePath))
	return hex.EncodeToString(mac.Sum(nil)), nil
}
