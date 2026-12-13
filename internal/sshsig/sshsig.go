// Package sshsig verifies the signature that `ssh-keygen -Y sign` writes
// (OpenSSH PROTOCOL.sshsig), for Ed25519 keys only, with the standard
// library only.
//
// The input is hostile. Verify reads at most MaxSignatureBytes, accepts one
// strict encoding, and refuses anything else instead of repairing it. An error
// names the rule that failed and never carries input bytes.
package sshsig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// MaxSignatureBytes is the size limit for an armoured signature and for a
// public key line. An Ed25519 signature is about 300 bytes.
const MaxSignatureBytes = 4 << 10

var (
	// ErrMalformed means the input is not the one strict encoding.
	ErrMalformed = errors.New("sshsig: malformed")
	// ErrWrongKey means the signature names a key other than the one given.
	ErrWrongKey = errors.New("sshsig: wrong key")
	// ErrNamespace means the signature names a namespace other than the one
	// given.
	ErrNamespace = errors.New("sshsig: wrong namespace")
	// ErrBadSignature means the signature does not match the message.
	ErrBadSignature = errors.New("sshsig: bad signature")
)

const (
	keyType    = "ssh-ed25519"
	magic      = "SSHSIG"
	hashName   = "sha512"
	beginLine  = "-----BEGIN SSH SIGNATURE-----"
	endLine    = "-----END SSH SIGNATURE-----"
	maxLineLen = 76 // ssh-keygen writes 70. The margin allows other writers.
	sigVersion = 1
	maxLines   = MaxSignatureBytes / 4
)

// reader reads SSH wire strings and refuses any short or extra byte.
type reader struct{ b []byte }

func (r *reader) str() ([]byte, bool) {
	if len(r.b) < 4 {
		return nil, false
	}
	n := binary.BigEndian.Uint32(r.b)
	if int64(n) > int64(len(r.b)-4) { // int64 holds every uint32 and every slice length
		return nil, false
	}
	s := r.b[4 : 4+n]
	r.b = r.b[4+n:]
	return s, true
}

// keyFromBlob reads string "ssh-ed25519" and string(32 bytes) and nothing more.
func keyFromBlob(blob []byte) (ed25519.PublicKey, bool) {
	r := reader{blob}
	typ, ok := r.str()
	if !ok || string(typ) != keyType {
		return nil, false
	}
	k, ok := r.str()
	if !ok || len(k) != ed25519.PublicKeySize || len(r.b) != 0 {
		return nil, false
	}
	return ed25519.PublicKey(bytes.Clone(k)), true
}

// ParsePublicKey reads one `ssh-ed25519 <base64> [comment]` line. A final
// newline is allowed. Any other key type is ErrMalformed.
func ParsePublicKey(line []byte) (ed25519.PublicKey, error) {
	if len(line) > MaxSignatureBytes {
		return nil, ErrMalformed
	}
	line = bytes.TrimSuffix(line, []byte("\n"))
	if bytes.ContainsAny(line, "\n\r\x00") {
		return nil, ErrMalformed
	}
	typ, rest, ok := bytes.Cut(line, []byte(" "))
	if !ok || string(typ) != keyType {
		return nil, ErrMalformed
	}
	b64, _, _ := bytes.Cut(rest, []byte(" "))
	blob, err := base64.StdEncoding.Strict().DecodeString(string(b64))
	if err != nil {
		return nil, ErrMalformed
	}
	pub, ok := keyFromBlob(blob)
	if !ok {
		return nil, ErrMalformed
	}
	return pub, nil
}

// unarmour returns the decoded blob between the armour lines.
func unarmour(in []byte) ([]byte, error) {
	if len(in) == 0 || len(in) > MaxSignatureBytes {
		return nil, ErrMalformed
	}
	in = bytes.TrimSuffix(in, []byte("\n"))
	lines := bytes.Split(in, []byte("\n"))
	if len(lines) < 3 || len(lines) > maxLines ||
		string(lines[0]) != beginLine || string(lines[len(lines)-1]) != endLine {
		return nil, ErrMalformed
	}
	var body []byte
	for _, l := range lines[1 : len(lines)-1] {
		if len(l) == 0 || len(l) > maxLineLen || !isBase64(l) {
			return nil, ErrMalformed
		}
		body = append(body, l...)
	}
	blob, err := base64.StdEncoding.Strict().DecodeString(string(body))
	if err != nil {
		return nil, ErrMalformed
	}
	return blob, nil
}

// isBase64 reports whether every byte is in the standard base64 alphabet. The
// Go decoder skips CR and LF, so without this check it would repair a line
// that holds one.
func isBase64(l []byte) bool {
	for _, c := range l {
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9',
			c == '+', c == '/', c == '=':
		default:
			return false
		}
	}
	return true
}

// Verify checks that armoured is a signature by pub, in namespace, over msg.
// The checks run in the order: encoding, key, namespace, signature.
func Verify(armoured []byte, pub ed25519.PublicKey, namespace string, msg []byte) error {
	sig, err := parseFor(armoured, pub, namespace)
	if err != nil {
		return err
	}
	return sig.check(pub, namespace, sha512.Sum512(msg))
}

// VerifyReader is Verify over a stream. It reads r to EOF, hashes it with
// SHA-512 and returns that digest, so a caller can later prove that a second
// read gave the same bytes. The encoding, key and namespace checks run before
// the first read. The caller bounds r: VerifyReader reads all of it. A read
// error is returned as it is and is never ErrBadSignature.
func VerifyReader(armoured []byte, pub ed25519.PublicKey, namespace string, r io.Reader) (digest [64]byte, err error) {
	sig, err := parseFor(armoured, pub, namespace)
	if err != nil {
		return digest, err
	}
	h := sha512.New()
	if _, err := io.Copy(h, r); err != nil {
		return digest, fmt.Errorf("sshsig: read message: %w", err)
	}
	h.Sum(digest[:0])
	return digest, sig.check(pub, namespace, digest)
}

// parsedSig is a signature whose encoding, key and namespace passed.
type parsedSig struct{ sig []byte }

// parseFor runs the encoding, key and namespace checks.
func parseFor(armoured []byte, pub ed25519.PublicKey, namespace string) (parsedSig, error) {
	blob, err := unarmour(armoured)
	if err != nil {
		return parsedSig{}, err
	}
	if len(blob) < len(magic)+4 || string(blob[:len(magic)]) != magic ||
		binary.BigEndian.Uint32(blob[len(magic):]) != sigVersion {
		return parsedSig{}, ErrMalformed
	}
	r := reader{blob[len(magic)+4:]}
	keyBlob, ok1 := r.str()
	ns, ok2 := r.str()
	reserved, ok3 := r.str()
	hash, ok4 := r.str()
	sigBlob, ok5 := r.str()
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || len(r.b) != 0 {
		return parsedSig{}, ErrMalformed
	}
	if len(reserved) != 0 || string(hash) != hashName {
		return parsedSig{}, ErrMalformed
	}
	embedded, ok := keyFromBlob(keyBlob)
	if !ok {
		return parsedSig{}, ErrMalformed
	}
	sr := reader{sigBlob}
	sigType, ok1 := sr.str()
	sig, ok2 := sr.str()
	if !ok1 || !ok2 || string(sigType) != keyType ||
		len(sig) != ed25519.SignatureSize || len(sr.b) != 0 {
		return parsedSig{}, ErrMalformed
	}

	if len(pub) != ed25519.PublicKeySize || !bytes.Equal(embedded, pub) {
		return parsedSig{}, ErrWrongKey
	}
	if string(ns) != namespace {
		return parsedSig{}, ErrNamespace
	}
	return parsedSig{sig: sig}, nil
}

// check verifies the signature over the SHA-512 digest of the message.
func (p parsedSig) check(pub ed25519.PublicKey, namespace string, sum [64]byte) error {
	signed := append([]byte(magic), wireString([]byte(namespace))...)
	signed = append(signed, wireString(nil)...)
	signed = append(signed, wireString([]byte(hashName))...)
	signed = append(signed, wireString(sum[:])...)
	if !ed25519.Verify(pub, signed, p.sig) {
		return ErrBadSignature
	}
	return nil
}

func wireString(b []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...) //nolint:gosec // G115: callers pass a hash, a key or a short namespace
}
