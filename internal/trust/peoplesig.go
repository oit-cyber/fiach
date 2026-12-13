package trust

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json/v2"
	"fmt"
	"time"

	"github.com/oit-cyber/fiach/internal/approval"
	"github.com/oit-cyber/fiach/internal/envelope"
)

// People signature wire constants.
const (
	PeopleSigFormat = "fiach.people-sig.v1"
	PeopleDomain    = "fiach/people/v1/"
	// MaxPeopleSigBytes bounds the envelope: the body is about 200 bytes.
	MaxPeopleSigBytes = 4 << 10
)

// peopleSigBody is the signed body of people.csv.sig.
type peopleSigBody struct {
	Format       string    `json:"format"`
	CustomerID   string    `json:"customer_id"`
	PeopleSHA256 string    `json:"people_sha256"`
	SignedAt     time.Time `json:"signed_at"`
}

func peopleSigErr(rule string) error { return fmt.Errorf("%w: %s", ErrPeopleSig, rule) }

// SignPeople signs the people bytes for the customer in rec. It refuses a
// key that is not the record's custodian key, and a list that does not parse,
// so the custodian never signs a list that Load would refuse.
func SignPeople(people []byte, rec Record, custodian ed25519.PrivateKey, at time.Time) ([]byte, error) {
	if len(custodian) != ed25519.PrivateKeySize {
		return nil, peopleSigErr("private key has the wrong length")
	}
	pub := ed25519.PublicKey(custodian[ed25519.SeedSize:])
	if envelope.KeyID(pub) != rec.CustodianKeyID || !bytes.Equal(pub, rec.custodianKey()) {
		return nil, peopleSigErr("key is not the custodian key of the record")
	}
	if _, err := approval.LoadPeople(bytes.NewReader(people)); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPeopleSig, err)
	}
	return envelope.Seal(PeopleDomain, custodian, peopleSigBody{
		Format:       PeopleSigFormat,
		CustomerID:   rec.CustomerID,
		PeopleSHA256: sha256Hex(people),
		SignedAt:     at.UTC(),
	})
}

// openPeopleSig verifies the envelope against the record's custodian key and
// decodes the body strictly. It reads no people bytes.
func openPeopleSig(sig []byte, rec Record) (peopleSigBody, error) {
	custodian := rec.custodianKey()
	keyOf := func(id string) (ed25519.PublicKey, bool) {
		return custodian, id == rec.CustodianKeyID
	}
	body, _, err := envelope.Open(PeopleDomain, sig, MaxPeopleSigBytes, keyOf)
	if err != nil {
		return peopleSigBody{}, fmt.Errorf("%w: %w", ErrPeopleSig, err)
	}
	var b peopleSigBody
	if err := json.Unmarshal(body, &b, json.RejectUnknownMembers(true)); err != nil {
		return peopleSigBody{}, peopleSigErr("body does not decode")
	}
	// Open does not check the body form. A zone other than UTC re-marshals
	// to other bytes, so the UTC rule is part of this comparison.
	b.SignedAt = b.SignedAt.UTC()
	again, err := json.Marshal(b, json.Deterministic(true))
	if err != nil || !bytes.Equal(again, body) {
		return peopleSigBody{}, peopleSigErr("body is not in canonical form")
	}
	if b.Format != PeopleSigFormat {
		return peopleSigBody{}, peopleSigErr("format is wrong")
	}
	if !isLowerHex64(b.PeopleSHA256) {
		return peopleSigBody{}, peopleSigErr("people_sha256 is not 64 lowercase hex")
	}
	return b, nil
}
