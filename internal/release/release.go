// Package release holds the public key that verifies a Fiach release. The key
// is built into the binary, so a copied binary checks its own updates without
// a key file on disk.
package release

import (
	"bytes"
	"crypto/ed25519"
	_ "embed"
	"errors"
	"fmt"

	"github.com/oit-cyber/fiach/internal/sshsig"
)

// ErrNoKey means release.pub holds no key line. The release key is not yet
// made, so no release can be verified.
var ErrNoKey = errors.New("release: no public key in release.pub")

var errTooManyKeys = errors.New("release: more than one key line in release.pub")

//go:embed release.pub
var keyFile []byte

// PublicKey returns the built-in release public key. It returns ErrNoKey until
// the key file holds a key line.
func PublicKey() (ed25519.PublicKey, error) {
	return parseKeyFile(keyFile)
}

// parseKeyFile reads the key file. Blank lines and lines that start with "#"
// are skipped. The file must hold exactly one key line. An error never carries
// the file bytes, only the line number.
func parseKeyFile(b []byte) (ed25519.PublicKey, error) {
	var key ed25519.PublicKey
	for n, line := range bytes.Split(b, []byte("\n")) {
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 || trimmed[0] == '#' {
			continue
		}
		if key != nil {
			return nil, errTooManyKeys
		}
		pub, err := sshsig.ParsePublicKey(line)
		if err != nil {
			return nil, fmt.Errorf("release: key line %d: %w", n+1, err)
		}
		key = pub
	}
	if key == nil {
		return nil, ErrNoKey
	}
	return key, nil
}
