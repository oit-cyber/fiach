// Package envelope is the signed JSON container for a plan file and an
// approval token. Open accepts one frame encoding only, and rejects anything
// else byte for byte, as the action log does.
//
// Open checks the frame only. It returns the body bytes as signed. A body
// with other spacing or member order that a key holder signed still opens.
// Each caller must decode the body strictly into its typed struct and
// require that a deterministic re-marshal equals the body bytes.
//
// Wire form: {"body":<body>,"key_id":"<hex>","sig":"<base64>"} and one
// newline. The signature covers the domain prefix and the body bytes. The
// caller picks the domain, so a plan can never pass as a token.
package envelope

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
)

var (
	// ErrMalformed means the input is not the one canonical encoding.
	ErrMalformed = errors.New("envelope: malformed")
	// ErrUnknownKey means the key ID is not one that the caller trusts.
	ErrUnknownKey = errors.New("envelope: unknown key")
	// ErrBadSignature means the signature does not match the domain and body.
	ErrBadSignature = errors.New("envelope: bad signature")
)

// wire is the decoded form. Field order is the encoding order.
type wire struct {
	Body  jsontext.Value `json:"body"`
	KeyID string         `json:"key_id"`
	Sig   string         `json:"sig"`
}

// KeyID names a public key: the lowercase hex SHA-256 of its bytes.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

// Hash is the hex SHA-256 of the domain and the body bytes.
func Hash(domain string, body []byte) string {
	sum := sha256.Sum256(signed(domain, body))
	return hex.EncodeToString(sum[:])
}

// Seal encodes body deterministically and signs it under domain.
func Seal(domain string, key ed25519.PrivateKey, body any) ([]byte, error) {
	b, err := json.Marshal(body, json.Deterministic(true))
	if err != nil {
		return nil, fmt.Errorf("envelope: encode body: %w", err)
	}
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("envelope: private key has the wrong length")
	}
	pub := ed25519.PublicKey(key[ed25519.SeedSize:])
	sig := ed25519.Sign(key, signed(domain, b))
	return encode(b, KeyID(pub), sig), nil
}

// Open checks the form, the key and the signature, and returns the body
// bytes as signed and the key ID. It does not check the body form: the
// caller must decode it strictly and compare a deterministic re-marshal.
// It never repairs: any difference from the one
// encoding is ErrMalformed. Errors name a rule and never carry input bytes.
func Open(domain string, raw []byte, maxBytes int, keyOf func(keyID string) (ed25519.PublicKey, bool)) ([]byte, string, error) {
	if len(raw) > maxBytes {
		return nil, "", fmt.Errorf("%w: over the size limit", ErrMalformed)
	}
	line, ok := bytes.CutSuffix(raw, []byte("\n"))
	if !ok {
		return nil, "", fmt.Errorf("%w: no trailing newline", ErrMalformed)
	}
	var w wire
	if err := json.Unmarshal(line, &w, json.RejectUnknownMembers(true)); err != nil {
		return nil, "", fmt.Errorf("%w: not an envelope", ErrMalformed)
	}
	if len(w.Body) == 0 || !isKeyID(w.KeyID) {
		return nil, "", fmt.Errorf("%w: missing body or bad key_id", ErrMalformed)
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(w.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, "", fmt.Errorf("%w: sig is not %d bytes of base64", ErrMalformed, ed25519.SignatureSize)
	}
	// JSON decoding accepts other spacing, member order and escapes. Only
	// the encoding that Seal writes is valid.
	if !bytes.Equal(raw, encode(w.Body, w.KeyID, sig)) {
		return nil, "", fmt.Errorf("%w: not in canonical form", ErrMalformed)
	}
	if keyOf == nil {
		return nil, "", fmt.Errorf("%w: no key lookup", ErrUnknownKey)
	}
	pub, ok := keyOf(w.KeyID)
	// The key must hash to the claimed ID, so a lookup cannot swap in a key.
	if !ok || len(pub) != ed25519.PublicKeySize || KeyID(pub) != w.KeyID {
		return nil, "", fmt.Errorf("%w: no key for this key_id", ErrUnknownKey)
	}
	if !ed25519.Verify(pub, signed(domain, w.Body), sig) {
		return nil, "", fmt.Errorf("%w: signature does not match", ErrBadSignature)
	}
	return w.Body, w.KeyID, nil
}

// encode is the one encoding of an envelope, newline included.
func encode(body []byte, keyID string, sig []byte) []byte {
	out := make([]byte, 0, len(body)+200)
	out = append(out, `{"body":`...)
	out = append(out, body...)
	out = append(out, `,"key_id":"`+keyID+`","sig":"`+base64.StdEncoding.EncodeToString(sig)+`"}`+"\n"...)
	return out
}

func signed(domain string, body []byte) []byte {
	return append([]byte(domain), body...)
}

// isKeyID reports whether s is 64 lowercase hex characters.
func isKeyID(s string) bool {
	if len(s) != 2*sha256.Size {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
