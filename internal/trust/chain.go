package trust

import (
	"bytes"
	"crypto/ed25519"

	"github.com/oit-cyber/fiach/internal/approval"
)

// Chain is a people list that passed every check, with its customer.
type Chain struct {
	People       *approval.People
	Customer     Record
	RecordSHA256 string
}

// Load runs the whole chain. The people bytes reach the CSV parser only after
// the record signature, the people signature, the customer ID and the people
// SHA-256 all pass. The people signature key is the one in the record.
func Load(people, peopleSig, record, recordSig []byte, release ed25519.PublicKey) (Chain, error) {
	if !validReleaseKey(release) {
		return Chain{}, ErrNoReleaseKey
	}
	rec, recSum, err := LoadRecord(record, recordSig, release)
	if err != nil {
		return Chain{}, err
	}
	body, err := openPeopleSig(peopleSig, rec)
	if err != nil {
		return Chain{}, err
	}
	if body.CustomerID != rec.CustomerID {
		return Chain{}, ErrCustomerMismatch
	}
	if len(people) > approval.MaxPeopleBytes || sha256Hex(people) != body.PeopleSHA256 {
		return Chain{}, ErrPeopleChanged
	}
	p, err := approval.LoadPeople(bytes.NewReader(people))
	if err != nil {
		return Chain{}, err
	}
	return Chain{People: p, Customer: rec, RecordSHA256: recSum}, nil
}
