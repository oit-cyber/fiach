// Package sshsigtest makes SSH signatures for tests in other packages. It
// writes the PROTOCOL.sshsig format with the standard library only, so a test
// needs no ssh-keygen and no private key file.
package sshsigtest

import (
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
)

func str(b []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...) //nolint:gosec // G115: test values are short
}

func keyBlob(pub ed25519.PublicKey) []byte {
	return append(str([]byte("ssh-ed25519")), str(pub)...)
}

// PublicKeyLine returns the authorized_keys line for pub, with no comment.
func PublicKeyLine(pub ed25519.PublicKey) []byte {
	return []byte("ssh-ed25519 " + base64.StdEncoding.EncodeToString(keyBlob(pub)) + "\n")
}

// Sign returns the armoured SSH signature of msg under namespace, in the form
// that ssh-keygen -Y sign writes.
func Sign(t testing.TB, priv ed25519.PrivateKey, namespace string, msg []byte) []byte {
	t.Helper()
	if len(priv) != ed25519.PrivateKeySize {
		t.Fatalf("sshsigtest: private key has %d bytes", len(priv))
	}
	pub := priv.Public().(ed25519.PublicKey) //nolint:errcheck // ed25519.PrivateKey.Public returns this type
	sum := sha512.Sum512(msg)
	signed := []byte("SSHSIG")
	signed = append(signed, str([]byte(namespace))...)
	signed = append(signed, str(nil)...)
	signed = append(signed, str([]byte("sha512"))...)
	signed = append(signed, str(sum[:])...)
	sig := append(str([]byte("ssh-ed25519")), str(ed25519.Sign(priv, signed))...)

	blob := []byte("SSHSIG")
	blob = binary.BigEndian.AppendUint32(blob, 1)
	blob = append(blob, str(keyBlob(pub))...)
	blob = append(blob, str([]byte(namespace))...)
	blob = append(blob, str(nil)...)
	blob = append(blob, str([]byte("sha512"))...)
	blob = append(blob, str(sig)...)

	enc := base64.StdEncoding.EncodeToString(blob)
	var b strings.Builder
	b.WriteString("-----BEGIN SSH SIGNATURE-----\n")
	for len(enc) > 70 {
		b.WriteString(enc[:70] + "\n")
		enc = enc[70:]
	}
	b.WriteString(enc + "\n-----END SSH SIGNATURE-----\n")
	return []byte(b.String())
}
