package release

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"testing"

	"github.com/oit-cyber/fiach/internal/sshsig"
	"github.com/oit-cyber/fiach/internal/sshsig/sshsigtest"
)

func testKey(t *testing.T, fill byte) ed25519.PublicKey {
	t.Helper()
	seed := bytes.Repeat([]byte{fill}, ed25519.SeedSize)
	pub, ok := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	if !ok {
		t.Fatal("test key is not an ed25519.PublicKey")
	}
	return pub
}

func TestParseKeyFile_CommentOnlyIsNoKey(t *testing.T) {
	in := []byte("# The Fiach release public key: one ssh-ed25519 line. Empty until the release key exists.\n")
	_, err := parseKeyFile(in)
	if !errors.Is(err, ErrNoKey) {
		t.Fatalf("parseKeyFile(comment only) error = %v, want ErrNoKey", err)
	}
}

func TestParseKeyFile_BlankLinesAreSkipped(t *testing.T) {
	pub := testKey(t, 0x42)
	in := []byte("\n# comment\n\n" + string(sshsigtest.PublicKeyLine(pub)) + "\n")
	got, err := parseKeyFile(in)
	if err != nil {
		t.Fatalf("parseKeyFile() error = %v", err)
	}
	if !bytes.Equal(got, pub) {
		t.Fatalf("parseKeyFile() key differs from the key in the file")
	}
}

func TestParseKeyFile_OneKeyLine(t *testing.T) {
	pub := testKey(t, 0x42)
	got, err := parseKeyFile(sshsigtest.PublicKeyLine(pub))
	if err != nil {
		t.Fatalf("parseKeyFile() error = %v", err)
	}
	if !bytes.Equal(got, pub) {
		t.Fatalf("parseKeyFile() key differs from the key in the file")
	}
}

func TestParseKeyFile_TwoKeyLinesIsError(t *testing.T) {
	in := append(sshsigtest.PublicKeyLine(testKey(t, 0x42)), sshsigtest.PublicKeyLine(testKey(t, 0x43))...)
	_, err := parseKeyFile(in)
	if err == nil {
		t.Fatal("parseKeyFile(two key lines) error = nil, want an error")
	}
	if errors.Is(err, ErrNoKey) {
		t.Fatalf("parseKeyFile(two key lines) error = ErrNoKey, want a different error")
	}
}

func TestParseKeyFile_RSALineIsError(t *testing.T) {
	in := []byte("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7 release\n")
	_, err := parseKeyFile(in)
	if !errors.Is(err, sshsig.ErrMalformed) {
		t.Fatalf("parseKeyFile(ssh-rsa) error = %v, want sshsig.ErrMalformed", err)
	}
}

func TestPublicKey_ShippedFile(t *testing.T) {
	pub, err := PublicKey()
	if err == nil {
		if len(pub) != ed25519.PublicKeySize {
			t.Fatalf("PublicKey() key length = %d, want %d", len(pub), ed25519.PublicKeySize)
		}
		return
	}
	if !errors.Is(err, ErrNoKey) {
		t.Fatalf("PublicKey() error = %v, want nil or ErrNoKey", err)
	}
}
