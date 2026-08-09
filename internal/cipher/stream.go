package cipher

import (
	"bytes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"io"
)

// Encrypt reads plaintext from r, encrypts it with suite using a key
// derived from password, and writes the ers container format to w. If
// name is non-empty, it is embedded (encrypted) in the container so
// Decrypt can recover the file's original name even if it was stored
// under a randomized/obfuscated name.
func Encrypt(w io.Writer, r io.Reader, suite Suite, password []byte, name string) error {
	if len(name) > MaxNameLen {
		return fmt.Errorf("name %q is too long to embed (%d bytes, max %d)", name, len(name), MaxNameLen)
	}

	salt, err := randomSalt()
	if err != nil {
		return fmt.Errorf("generate salt: %w", err)
	}

	version := byte(VersionPlain)
	if name != "" {
		version = VersionNamed
	}

	header := make([]byte, 0, HeaderSize)
	header = append(header, Magic...)
	header = append(header, version, byte(suite))
	header = append(header, salt...)
	header = append(header, scryptLogN, scryptR, scryptP)
	if _, err := w.Write(header); err != nil {
		return fmt.Errorf("write header: %w", err)
	}

	key, err := deriveKey(suite, password, salt, scryptLogN, scryptR, scryptP)
	if err != nil {
		return fmt.Errorf("derive key: %w", err)
	}
	defer clear(key)
	aead, err := suite.newAEAD(key)
	if err != nil {
		return fmt.Errorf("init cipher: %w", err)
	}

	if name != "" {
		nonce := nameBlobNonce()
		nameCipher := aead.Seal(nil, nonce[:], []byte(name), nil)
		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(nameCipher)))
		if _, err := w.Write(lenBuf[:]); err != nil {
			return fmt.Errorf("write name length: %w", err)
		}
		if _, err := w.Write(nameCipher); err != nil {
			return fmt.Errorf("write embedded name: %w", err)
		}
	}

	return encryptChunks(w, r, aead)
}

func encryptChunks(w io.Writer, r io.Reader, aead cipher.AEAD) error {
	current := make([]byte, ChunkSize)
	n, err := io.ReadFull(r, current)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return fmt.Errorf("read plaintext: %w", err)
	}
	current = current[:n]

	var counter uint64
	for {
		next := make([]byte, ChunkSize)
		nn, nerr := io.ReadFull(r, next)
		if nerr != nil && nerr != io.EOF && nerr != io.ErrUnexpectedEOF {
			return fmt.Errorf("read plaintext: %w", nerr)
		}
		next = next[:nn]
		isFinal := nn == 0 && nerr != nil

		if err := sealChunk(w, aead, counter, current, isFinal); err != nil {
			return err
		}
		if isFinal {
			return nil
		}
		counter++
		current = next
	}
}

func sealChunk(w io.Writer, aead cipher.AEAD, counter uint64, plaintext []byte, final bool) error {
	nonce := chunkNonce(counter, final)
	ciphertext := aead.Seal(nil, nonce[:], plaintext, nil)

	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(ciphertext)))
	if _, err := w.Write(lenBuf[:]); err != nil {
		return fmt.Errorf("write chunk length: %w", err)
	}
	if _, err := w.Write(ciphertext); err != nil {
		return fmt.Errorf("write chunk: %w", err)
	}
	return nil
}

// Decrypt reads an ers container from r, decrypts it using a key derived
// from password, and writes the recovered plaintext to w. It returns
// the original file name if one was embedded by Encrypt (i.e. the
// container was written with a non-empty name), or "" otherwise.
func Decrypt(w io.Writer, r io.Reader, password []byte) (string, error) {
	header := make([]byte, HeaderSize)
	if _, err := io.ReadFull(r, header); err != nil {
		return "", fmt.Errorf("read header: %w", err)
	}
	if !bytes.Equal(header[:len(Magic)], []byte(Magic)) {
		return "", fmt.Errorf("not an ers-encrypted file (bad magic)")
	}
	off := len(Magic)
	version := header[off]
	off++
	if version != VersionPlain && version != VersionNamed {
		return "", fmt.Errorf("unsupported ers container version %d", version)
	}
	suite := Suite(header[off])
	off++
	salt := header[off : off+SaltSize]
	off += SaltSize
	logN := int(header[off])
	r8 := int(header[off+1])
	p := int(header[off+2])

	key, err := deriveKey(suite, password, salt, logN, r8, p)
	if err != nil {
		return "", fmt.Errorf("derive key: %w", err)
	}
	defer clear(key)
	aead, err := suite.newAEAD(key)
	if err != nil {
		return "", fmt.Errorf("init cipher: %w", err)
	}

	var name string
	if version == VersionNamed {
		lenBuf := make([]byte, 2)
		if _, err := io.ReadFull(r, lenBuf); err != nil {
			return "", fmt.Errorf("read embedded name length: %w", err)
		}
		nameCipher := make([]byte, binary.BigEndian.Uint16(lenBuf))
		if _, err := io.ReadFull(r, nameCipher); err != nil {
			return "", fmt.Errorf("read embedded name: %w", err)
		}
		nonce := nameBlobNonce()
		namePlain, aerr := aead.Open(nil, nonce[:], nameCipher, nil)
		if aerr != nil {
			return "", fmt.Errorf("decryption failed (wrong password or corrupted/truncated data)")
		}
		name = string(namePlain)
	}

	if err := decryptChunks(w, r, aead); err != nil {
		return "", err
	}
	return name, nil
}

func decryptChunks(w io.Writer, r io.Reader, aead cipher.AEAD) error {
	lenBuf := make([]byte, 4)
	if _, err := io.ReadFull(r, lenBuf); err != nil {
		return fmt.Errorf("read chunk length: %w", err)
	}
	curCipher, err := readCipherChunk(r, binary.BigEndian.Uint32(lenBuf), aead.Overhead())
	if err != nil {
		return err
	}

	var counter uint64
	for {
		nextLenBuf := make([]byte, 4)
		nn, nerr := io.ReadFull(r, nextLenBuf)

		var isFinal bool
		switch {
		case nerr == nil:
			isFinal = false
		case nerr == io.EOF && nn == 0:
			isFinal = true
		default:
			return fmt.Errorf("truncated encrypted stream: %w", nerr)
		}

		nonce := chunkNonce(counter, isFinal)
		plain, aerr := aead.Open(nil, nonce[:], curCipher, nil)
		if aerr != nil {
			return fmt.Errorf("decryption failed (wrong password or corrupted/truncated data)")
		}
		if _, err := w.Write(plain); err != nil {
			return fmt.Errorf("write plaintext: %w", err)
		}
		if isFinal {
			return nil
		}
		counter++

		curCipher, err = readCipherChunk(r, binary.BigEndian.Uint32(nextLenBuf), aead.Overhead())
		if err != nil {
			return err
		}
	}
}

func readCipherChunk(r io.Reader, length uint32, overhead int) ([]byte, error) {
	if length < uint32(overhead) || length > uint32(ChunkSize+overhead) {
		return nil, fmt.Errorf("invalid encrypted chunk length %d", length)
	}
	ciphertext := make([]byte, int(length))
	if _, err := io.ReadFull(r, ciphertext); err != nil {
		return nil, fmt.Errorf("read chunk: %w", err)
	}
	return ciphertext, nil
}
