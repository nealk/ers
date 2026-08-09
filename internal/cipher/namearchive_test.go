package cipher

import (
	"bytes"
	"testing"
)

func TestNameArchiveRoundTripAndDeterministicNames(t *testing.T) {
	password := []byte("correct horse battery staple")
	metadata, key, err := NewNameArchive(password)
	if err != nil {
		t.Fatalf("NewNameArchive: %v", err)
	}
	defer clear(key)
	if len(metadata) != NameArchiveMetadataSize {
		t.Fatalf("metadata length = %d, want %d", len(metadata), NameArchiveMetadataSize)
	}

	openedKey, err := OpenNameArchive(metadata, password)
	if err != nil {
		t.Fatalf("OpenNameArchive: %v", err)
	}
	defer clear(openedKey)
	if !bytes.Equal(openedKey, key) {
		t.Fatal("opened naming key differs from newly created key")
	}

	first, err := ObfuscatedName(key, "left/report.txt")
	if err != nil {
		t.Fatalf("ObfuscatedName: %v", err)
	}
	again, _ := ObfuscatedName(openedKey, "left/report.txt")
	other, _ := ObfuscatedName(key, "right/report.txt")
	if first != again {
		t.Fatalf("same archive and path produced %q then %q", first, again)
	}
	if first == other {
		t.Fatal("different full relative paths produced the same name")
	}
}

func TestNameArchiveSaltSeparatesArchives(t *testing.T) {
	password := []byte("same password")
	_, firstKey, err := NewNameArchive(password)
	if err != nil {
		t.Fatalf("first NewNameArchive: %v", err)
	}
	defer clear(firstKey)
	_, secondKey, err := NewNameArchive(password)
	if err != nil {
		t.Fatalf("second NewNameArchive: %v", err)
	}
	defer clear(secondKey)
	first, _ := ObfuscatedName(firstKey, "docs/report.txt")
	second, _ := ObfuscatedName(secondKey, "docs/report.txt")
	if first == second {
		t.Fatal("separate archives produced the same opaque name")
	}
}

func TestNameArchiveRejectsWrongPasswordAndTampering(t *testing.T) {
	metadata, key, err := NewNameArchive([]byte("right password"))
	if err != nil {
		t.Fatalf("NewNameArchive: %v", err)
	}
	clear(key)
	if _, err := OpenNameArchive(metadata, []byte("wrong password")); err == nil {
		t.Fatal("wrong password opened name archive")
	}
	tampered := append([]byte(nil), metadata...)
	tampered[len(tampered)-1] ^= 1
	if _, err := OpenNameArchive(tampered, []byte("right password")); err == nil {
		t.Fatal("tampered name archive metadata was accepted")
	}
}
