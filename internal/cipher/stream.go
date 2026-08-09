package cipher

import (
	"bytes"
	"compress/gzip"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"io"
)

// Encrypt reads plaintext from r, encrypts it with suite using a key
// derived from password, and writes the ers container format to w. If
// name is non-empty, it is embedded (encrypted) in the container so
// Decrypt can recover the file's original name even if it was stored
// under a randomized/obfuscated name. When compress is true, plaintext is
// gzip-compressed before encryption and the container header records this so
// Decrypt can decompress it automatically.
func Encrypt(w io.Writer, r io.Reader, suite Suite, password []byte, name string, compress bool) error {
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
	if compress {
		version |= versionCompressed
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

	if compress {
		// Bind the compression marker to each encrypted chunk. Without this,
		// changing the otherwise plaintext header flag could make a decryptor
		// emit gzip bytes instead of the original file contents.
		return encryptCompressedChunks(w, r, aead, []byte{version})
	}
	return encryptChunks(w, r, aead)
}

// encryptCompressedChunks streams gzip output into the encrypted chunk
// writer. The pipe keeps memory bounded while allowing gzip to use a single
// compression stream across every encrypted chunk.
func encryptCompressedChunks(w io.Writer, r io.Reader, aead cipher.AEAD, aad []byte) error {
	compressed, writer := io.Pipe()
	compressErr := make(chan error, 1)
	go func() {
		gzipWriter := gzip.NewWriter(writer)
		_, err := io.Copy(gzipWriter, r)
		if closeErr := gzipWriter.Close(); err == nil {
			err = closeErr
		}
		_ = writer.CloseWithError(err)
		compressErr <- err
	}()

	err := encryptChunksWithAAD(w, compressed, aead, aad)
	if err != nil {
		_ = compressed.CloseWithError(err)
	}
	producerErr := <-compressErr
	if err != nil {
		return err
	}
	if producerErr != nil {
		return fmt.Errorf("compress plaintext: %w", producerErr)
	}
	return nil
}

func encryptChunks(w io.Writer, r io.Reader, aead cipher.AEAD) error {
	return encryptChunksWithAAD(w, r, aead, nil)
}

func encryptChunksWithAAD(w io.Writer, r io.Reader, aead cipher.AEAD, aad []byte) error {
	current := make([]byte, ChunkSize)
	n, err := io.ReadFull(r, current)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return fmt.Errorf("read plaintext: %w", err)
	}
	current = current[:n]

	var counter uint64
	for {
		// Read one chunk ahead so the final-chunk flag is applied only after
		// EOF is known. That flag makes truncation detectable on decrypt.
		next := make([]byte, ChunkSize)
		nn, nerr := io.ReadFull(r, next)
		if nerr != nil && nerr != io.EOF && nerr != io.ErrUnexpectedEOF {
			return fmt.Errorf("read plaintext: %w", nerr)
		}
		next = next[:nn]
		isFinal := nn == 0 && nerr != nil

		if err := sealChunk(w, aead, counter, current, isFinal, aad); err != nil {
			return err
		}
		if isFinal {
			return nil
		}
		counter++
		current = next
	}
}

func sealChunk(w io.Writer, aead cipher.AEAD, counter uint64, plaintext []byte, final bool, aad []byte) error {
	nonce := chunkNonce(counter, final)
	ciphertext := aead.Seal(nil, nonce[:], plaintext, aad)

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
	versionAndFlags := header[off]
	off++
	compressed := versionAndFlags&versionCompressed != 0
	version := versionAndFlags &^ versionCompressed
	if version != VersionPlain && version != VersionNamed {
		return "", fmt.Errorf("unsupported ers container version %d", versionAndFlags)
	}
	suite := Suite(header[off])
	off++
	salt := header[off : off+SaltSize]
	off += SaltSize
	logN := int(header[off])
	// r8 avoids shadowing the input reader named r.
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

	if compressed {
		if err := decryptCompressedChunks(w, r, aead, []byte{versionAndFlags}); err != nil {
			return "", err
		}
	} else if err := decryptChunks(w, r, aead); err != nil {
		return "", err
	}
	return name, nil
}

// decryptCompressedChunks decrypts the authenticated gzip stream and writes
// the decompressed plaintext to w. The pipe preserves streaming behavior and
// ensures an authentication failure remains visible to the caller.
func decryptCompressedChunks(w io.Writer, r io.Reader, aead cipher.AEAD, aad []byte) error {
	compressed, writer := io.Pipe()
	decryptErr := make(chan error, 1)
	go func() {
		err := decryptChunksWithAAD(writer, r, aead, aad)
		_ = writer.CloseWithError(err)
		decryptErr <- err
	}()

	gzipReader, err := gzip.NewReader(compressed)
	if err != nil {
		_ = compressed.CloseWithError(err)
		<-decryptErr
		return fmt.Errorf("decompress plaintext: %w", err)
	}
	_, copyErr := io.Copy(w, gzipReader)
	if closeErr := gzipReader.Close(); copyErr == nil {
		copyErr = closeErr
	}
	if copyErr != nil {
		_ = compressed.CloseWithError(copyErr)
	} else {
		_ = compressed.Close()
	}
	streamErr := <-decryptErr
	if streamErr != nil && copyErr == nil {
		return streamErr
	}
	if copyErr != nil {
		return fmt.Errorf("decompress plaintext: %w", copyErr)
	}
	return nil
}

func decryptChunks(w io.Writer, r io.Reader, aead cipher.AEAD) error {
	return decryptChunksWithAAD(w, r, aead, nil)
}

func decryptChunksWithAAD(w io.Writer, r io.Reader, aead cipher.AEAD, aad []byte) error {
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
		plain, aerr := aead.Open(nil, nonce[:], curCipher, aad)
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
