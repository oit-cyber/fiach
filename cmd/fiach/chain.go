package main

import (
	"crypto/ed25519"
	"errors"
	"fmt"

	"github.com/oit-cyber/fiach/internal/approval"
	"github.com/oit-cyber/fiach/internal/asset"
	"github.com/oit-cyber/fiach/internal/release"
	"github.com/oit-cyber/fiach/internal/trust"
)

// releaseKey is a variable so a test can stand in for the built-in key. The
// shipped key file may hold no key yet.
var releaseKey = release.PublicKey

// maxSigBytes bounds a .sig file. An SSH Ed25519 signature is about 300 bytes
// and the people signature body about 200, so 4 KiB is generous and small.
const maxSigBytes = 4 << 10

var errNoReleaseKey = errors.New("this build has no release key")

// builtinKey returns the release key, or a plain refusal when the build has none.
func builtinKey() (ed25519.PublicKey, error) {
	key, err := releaseKey()
	switch {
	case errors.Is(err, release.ErrNoKey), errors.Is(err, trust.ErrNoReleaseKey):
		return nil, errNoReleaseKey
	case err != nil:
		return nil, fmt.Errorf("release key: %w", err)
	}
	return key, nil
}

// readSigned reads a file and its .sig once each, with a limit for each. A
// missing .sig is a refusal, never a default.
func readSigned(path string, limit int64, what string) (data, sig []byte, err error) {
	if data, err = readLimited(path, limit, what); err != nil {
		return nil, nil, err
	}
	if sig, err = readLimited(path+".sig", maxSigBytes, what+" signature"); err != nil {
		return nil, nil, err
	}
	return data, sig, nil
}

// readRecordFiles reads the customer record and its signature.
func readRecordFiles(customerPath string) (raw, sig []byte, err error) {
	return readSigned(customerPath, trust.MaxRecordBytes, "customer record")
}

// loadRecord verifies the customer record against the release key. It returns
// the record and the SHA-256 of its bytes.
func loadRecord(customerPath string) (trust.Record, string, error) {
	key, err := builtinKey()
	if err != nil {
		return trust.Record{}, "", err
	}
	raw, sig, err := readRecordFiles(customerPath)
	if err != nil {
		return trust.Record{}, "", err
	}
	return trust.LoadRecord(raw, sig, key)
}

// loadSignedInventory reads the inventory and its .sig once each and returns
// the inventory only when the custodian signed exactly these bytes. plan,
// approve and respond use it, so an operator cannot change an OT row to IT.
func loadSignedInventory(path string, rec trust.Record) (*asset.Inventory, error) {
	data, sig, err := readSigned(path, asset.MaxInventoryBytes, "inventory")
	if err != nil {
		return nil, err
	}
	return trust.LoadInventory(data, sig, rec)
}

// loadChain runs the whole trust chain for a people list and its customer
// record. Each file is read once, so the bytes that are checked are the bytes
// that are used.
func loadChain(peoplePath, customerPath string) (trust.Chain, error) {
	key, err := builtinKey()
	if err != nil {
		return trust.Chain{}, err
	}
	record, recordSig, err := readRecordFiles(customerPath)
	if err != nil {
		return trust.Chain{}, err
	}
	people, peopleSig, err := readSigned(peoplePath, approval.MaxPeopleBytes, "people list")
	if err != nil {
		return trust.Chain{}, err
	}
	return trust.Load(people, peopleSig, record, recordSig, key)
}
