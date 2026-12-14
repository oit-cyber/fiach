package trust

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json/v2"
	"fmt"
	"time"

	"github.com/oit-cyber/fiach/internal/asset"
	"github.com/oit-cyber/fiach/internal/envelope"
)

// Inventory signature wire constants.
const (
	InventorySigFormat = "fiach.inventory-sig.v1"
	InventoryDomain    = "fiach/inventory/v1/"
	// MaxInventorySigBytes bounds the envelope: the body is about 200 bytes.
	MaxInventorySigBytes = 4 << 10
)

// inventorySigBody is the signed body of inventory.csv.sig.
type inventorySigBody struct {
	Format          string    `json:"format"`
	CustomerID      string    `json:"customer_id"`
	InventorySHA256 string    `json:"inventory_sha256"`
	SignedAt        time.Time `json:"signed_at"`
}

func inventorySigErr(rule string) error { return fmt.Errorf("%w: %s", ErrInventorySig, rule) }

// SignInventory signs the inventory bytes for the customer in rec. It refuses
// a key that is not the record's custodian key, and an inventory that does not
// load whole, so the custodian never signs a row that Load would reject. The
// signature stops an operator from changing an OT row to IT.
func SignInventory(inv []byte, rec Record, custodian ed25519.PrivateKey, at time.Time) ([]byte, error) {
	if len(custodian) != ed25519.PrivateKeySize {
		return nil, inventorySigErr("private key has the wrong length")
	}
	pub := ed25519.PublicKey(custodian[ed25519.SeedSize:])
	if envelope.KeyID(pub) != rec.CustodianKeyID || !bytes.Equal(pub, rec.custodianKey()) {
		return nil, inventorySigErr("key is not the custodian key of the record")
	}
	_, rejected, err := asset.Load(bytes.NewReader(inv))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInventorySig, err)
	}
	if len(rejected) > 0 {
		return nil, inventorySigErr("inventory has a rejected row")
	}
	return envelope.Seal(InventoryDomain, custodian, inventorySigBody{
		Format:          InventorySigFormat,
		CustomerID:      rec.CustomerID,
		InventorySHA256: sha256Hex(inv),
		SignedAt:        at.UTC(),
	})
}

// openInventorySig verifies the envelope against the record's custodian key
// and decodes the body strictly. It reads no inventory bytes.
func openInventorySig(sig []byte, rec Record) (inventorySigBody, error) {
	custodian := rec.custodianKey()
	keyOf := func(id string) (ed25519.PublicKey, bool) {
		return custodian, id == rec.CustodianKeyID
	}
	body, _, err := envelope.Open(InventoryDomain, sig, MaxInventorySigBytes, keyOf)
	if err != nil {
		return inventorySigBody{}, fmt.Errorf("%w: %w", ErrInventorySig, err)
	}
	var b inventorySigBody
	if err := json.Unmarshal(body, &b, json.RejectUnknownMembers(true)); err != nil {
		return inventorySigBody{}, inventorySigErr("body does not decode")
	}
	// A zone other than UTC re-marshals to other bytes, so the UTC rule is
	// part of this comparison.
	b.SignedAt = b.SignedAt.UTC()
	again, err := json.Marshal(b, json.Deterministic(true))
	if err != nil || !bytes.Equal(again, body) {
		return inventorySigBody{}, inventorySigErr("body is not in canonical form")
	}
	if b.Format != InventorySigFormat {
		return inventorySigBody{}, inventorySigErr("format is wrong")
	}
	if !isLowerHex64(b.InventorySHA256) {
		return inventorySigBody{}, inventorySigErr("inventory_sha256 is not 64 lowercase hex")
	}
	return b, nil
}

// LoadInventory returns the inventory when sig is the custodian's signature
// over exactly these bytes for the customer in rec. It reads no CSV byte
// before the signature, the customer and the SHA-256 all check out.
func LoadInventory(inv, sig []byte, rec Record) (*asset.Inventory, error) {
	body, err := openInventorySig(sig, rec)
	if err != nil {
		return nil, err
	}
	// This is not ErrCustomerMismatch: its text names the people list.
	if body.CustomerID != rec.CustomerID {
		return nil, inventorySigErr("signed for another customer")
	}
	if len(inv) > asset.MaxInventoryBytes || sha256Hex(inv) != body.InventorySHA256 {
		return nil, ErrInventoryChanged
	}
	loaded, rejected, err := asset.Load(bytes.NewReader(inv))
	if err != nil {
		return nil, inventorySigErr("signed inventory does not load")
	}
	if len(rejected) > 0 {
		return nil, inventorySigErr("signed inventory has a rejected row")
	}
	return loaded, nil
}
