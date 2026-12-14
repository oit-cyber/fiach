// Package trust checks the chain from the built-in release key to the people
// list: the release key signs the customer record, the custodian key in that
// record signs the people list, and the people list names every other key.
//
// Nothing here reads bytes that no key has signed: Load verifies every
// signature and hash before the people bytes reach the CSV parser.
package trust

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"time"

	"github.com/oit-cyber/fiach/internal/envelope"
	"github.com/oit-cyber/fiach/internal/sshsig"
)

// Wire constants and limits.
const (
	RecordFormat    = "fiach.customer.v1"
	RecordNamespace = "fiach-customer@oit-cyber"
	MaxRecordBytes  = 4 << 10

	maxIDBytes   = 64
	maxNameBytes = 128
)

// Errors. Each message names a rule and never carries input bytes.
var (
	// ErrNoReleaseKey means the build holds no usable release public key.
	ErrNoReleaseKey = errors.New("trust: no release key")
	// ErrRecord means the customer record or its signature was refused.
	ErrRecord = errors.New("trust: customer record refused")
	// ErrPeopleSig means the people list signature was refused.
	ErrPeopleSig = errors.New("trust: people list signature refused")
	// ErrPeopleChanged means the people bytes are not the bytes that were signed.
	ErrPeopleChanged = errors.New("trust: people list changed since it was signed")
	// ErrInventorySig means the inventory signature was refused.
	ErrInventorySig = errors.New("trust: inventory signature refused")
	// ErrInventoryChanged means the inventory bytes are not the bytes that were signed.
	ErrInventoryChanged = errors.New("trust: inventory changed since it was signed")
	// ErrCustomerMismatch means the people signature is for another customer.
	ErrCustomerMismatch = errors.New("trust: people signature is for another customer")
	// ErrLogInit means the first log entry is not a valid init for the customer.
	ErrLogInit = errors.New("trust: log init refused")
)

// Record is the customer record that the release key signs.
type Record struct {
	Format             string    `json:"format"`
	CustomerID         string    `json:"customer_id"`
	CustomerName       string    `json:"customer_name"`
	CustodianPublicKey string    `json:"custodian_public_key"`
	CustodianKeyID     string    `json:"custodian_key_id"`
	IssuedAt           time.Time `json:"issued_at"`
}

func recordErr(rule string) error { return fmt.Errorf("%w: %s", ErrRecord, rule) }

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ValidCustomerID reports whether s is a customer ID: 1 to 64 bytes of
// lowercase letters, digits and hyphens. The plan reader uses this same rule.
func ValidCustomerID(s string) bool { return validID(s) }

// validID reports whether s is 1 to 64 bytes of lowercase letters, digits and hyphens.
func validID(s string) bool {
	if len(s) == 0 || len(s) > maxIDBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// validName reports whether s is 1 to 128 bytes of printable ASCII (0x20 to
// 0x7E). Non-ASCII text is refused, so a homoglyph or a combining mark
// cannot make one customer look like another.
func validName(s string) bool {
	if len(s) == 0 || len(s) > maxNameBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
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

// check returns the first rule that r breaks, or "".
func (r Record) check() string {
	switch {
	case r.Format != RecordFormat:
		return "format is wrong"
	case !validID(r.CustomerID):
		return "customer_id is not 1 to 64 of a-z, 0-9, hyphen"
	case !validName(r.CustomerName):
		return "customer_name is not 1 to 128 bytes of printable ASCII"
	case !isLowerHex64(r.CustodianPublicKey):
		return "custodian_public_key is not 64 lowercase hex"
	case r.CustodianKeyID != envelope.KeyID(r.custodianKey()):
		return "custodian_key_id does not match custodian_public_key"
	}
	return ""
}

// custodianKey decodes the key. Call it only after the hex form is checked
// or when a bad key may safely yield an empty key.
func (r Record) custodianKey() ed25519.PublicKey {
	b, err := hex.DecodeString(r.CustodianPublicKey)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil
	}
	return b
}

// MakeRecord returns the canonical record bytes. It refuses a bad ID or name.
func MakeRecord(id, name string, custodian ed25519.PublicKey, at time.Time) ([]byte, error) {
	if len(custodian) != ed25519.PublicKeySize {
		return nil, recordErr("custodian key has the wrong length")
	}
	r := Record{
		Format:             RecordFormat,
		CustomerID:         id,
		CustomerName:       name,
		CustodianPublicKey: hex.EncodeToString(custodian),
		CustodianKeyID:     envelope.KeyID(custodian),
		IssuedAt:           at.UTC(),
	}
	if rule := r.check(); rule != "" {
		return nil, recordErr(rule)
	}
	b, err := json.Marshal(r, json.Deterministic(true))
	if err != nil {
		return nil, fmt.Errorf("trust: encode record: %w", err)
	}
	return b, nil
}

func validReleaseKey(k ed25519.PublicKey) bool { return len(k) == ed25519.PublicKeySize }

// LoadRecord verifies the release signature, then decodes the record
// strictly. It returns the record and the hex SHA-256 of raw. It never
// repairs: bytes that differ from the canonical form are refused.
func LoadRecord(raw, sig []byte, release ed25519.PublicKey) (Record, string, error) {
	return loadRecord(raw, sig, release, MaxRecordBytes)
}

// loadRecord takes the size limit as a parameter so a test can reach the size rule.
func loadRecord(raw, sig []byte, release ed25519.PublicKey, maxBytes int) (Record, string, error) {
	if !validReleaseKey(release) {
		return Record{}, "", ErrNoReleaseKey
	}
	if len(raw) > maxBytes {
		return Record{}, "", recordErr("over the size limit")
	}
	// Verify first, so unsigned bytes never reach the JSON decoder.
	if err := sshsig.Verify(sig, release, RecordNamespace, raw); err != nil {
		return Record{}, "", fmt.Errorf("%w: release signature: %w", ErrRecord, err)
	}
	var r Record
	if err := json.Unmarshal(raw, &r, json.RejectUnknownMembers(true)); err != nil {
		return Record{}, "", recordErr("does not decode")
	}
	// A time in another zone re-marshals to other bytes, so UTC is required here too.
	r.IssuedAt = r.IssuedAt.UTC()
	again, err := json.Marshal(r, json.Deterministic(true))
	if err != nil || string(again) != string(raw) {
		return Record{}, "", recordErr("not in canonical form")
	}
	if rule := r.check(); rule != "" {
		return Record{}, "", recordErr(rule)
	}
	return r, sha256Hex(raw), nil
}
