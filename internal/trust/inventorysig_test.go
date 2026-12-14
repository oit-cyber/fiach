package trust

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json/v2"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/oit-cyber/fiach/internal/envelope"
	"github.com/oit-cyber/fiach/internal/sshsig/sshsigtest"
)

func inventoryBytes(t testing.TB) []byte {
	t.Helper()
	b, err := os.ReadFile("../assess/testdata/inventory.csv")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustSignInventory(t testing.TB, inv []byte, rec Record) []byte {
	t.Helper()
	sig, err := SignInventory(inv, rec, custodianPriv, at)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// refusalOf asserts the refusal kind and a nil inventory, and returns the error.
func refusalOf(t *testing.T, inv, sig []byte, rec Record, want error) error {
	t.Helper()
	got, err := LoadInventory(inv, sig, rec)
	if !errors.Is(err, want) {
		t.Fatalf("err = %v, want %v", err, want)
	}
	if got != nil {
		t.Fatal("a refused load returned an inventory")
	}
	return err
}

func wantInventoryRefusal(t *testing.T, inv, sig []byte, rec Record, want error) {
	t.Helper()
	if err := refusalOf(t, inv, sig, rec, want); err == nil {
		t.Fatal("no error")
	}
}

func TestInventorySig_RoundTrip(t *testing.T) {
	rec := mustLoadRecord(t, "a")
	inv := inventoryBytes(t)
	got, err := LoadInventory(inv, mustSignInventory(t, inv, rec), rec)
	if err != nil {
		t.Fatal(err)
	}
	if got.SHA256() != sha256Hex(inv) {
		t.Fatalf("SHA256 = %s, want %s", got.SHA256(), sha256Hex(inv))
	}
}

func TestInventorySig_OneByteChangeRefused(t *testing.T) {
	rec := mustLoadRecord(t, "a")
	inv := inventoryBytes(t)
	sig := mustSignInventory(t, inv, rec)
	changed := bytes.Replace(inv, []byte("IT"), []byte("OT"), 1)
	if bytes.Equal(changed, inv) {
		t.Fatal("test input has no IT row to change")
	}
	wantInventoryRefusal(t, changed, sig, rec, ErrInventoryChanged)
}

func TestInventorySig_OtherCustomerRefused(t *testing.T) {
	recA := mustLoadRecord(t, "a")
	raw, err := MakeRecord("b", "Other Water", pubOf(otherPriv), at)
	if err != nil {
		t.Fatal(err)
	}
	recB, _, err := LoadRecord(raw, sshsigtest.Sign(t, releasePriv, RecordNamespace, raw), pubOf(releasePriv))
	if err != nil {
		t.Fatal(err)
	}
	inv := inventoryBytes(t)
	wantInventoryRefusal(t, inv, mustSignInventory(t, inv, recA), recB, ErrInventorySig)
}

func TestInventorySig_SameCustodianOtherCustomer(t *testing.T) {
	recA := mustLoadRecord(t, "a")
	recB := mustLoadRecord(t, "b")
	inv := inventoryBytes(t)
	err := refusalOf(t, inv, mustSignInventory(t, inv, recA), recB, ErrInventorySig)
	if !strings.Contains(err.Error(), "another customer") {
		t.Fatalf("err = %v, want the rule 'another customer'", err)
	}
	if errors.Is(err, ErrCustomerMismatch) {
		t.Fatal("the error names the people list")
	}
}

func TestInventorySig_PeopleSigRefused(t *testing.T) {
	rec := mustLoadRecord(t, "a")
	psig, err := SignPeople(peopleCSV(), rec, custodianPriv, at)
	if err != nil {
		t.Fatal(err)
	}
	wantInventoryRefusal(t, inventoryBytes(t), psig, rec, ErrInventorySig)
}

func TestInventorySig_EmptyAndOversizeSigRefused(t *testing.T) {
	rec := mustLoadRecord(t, "a")
	inv := inventoryBytes(t)
	wantInventoryRefusal(t, inv, []byte{}, rec, ErrInventorySig)
	wantInventoryRefusal(t, inv, make([]byte, MaxInventorySigBytes+1), rec, ErrInventorySig)
}

func TestSignInventory_RefusesNonCustodianKey(t *testing.T) {
	rec := mustLoadRecord(t, "a")
	sig, err := SignInventory(inventoryBytes(t), rec, operatorPriv, at)
	if !errors.Is(err, ErrInventorySig) || sig != nil {
		t.Fatalf("sig = %d bytes, err = %v, want ErrInventorySig and no signature", len(sig), err)
	}
	// Positive control: the custodian key signs the same bytes.
	if _, err := SignInventory(inventoryBytes(t), rec, custodianPriv, at); err != nil {
		t.Fatalf("custodian key refused: %v", err)
	}
}

func TestSignInventory_RefusesRejectedRows(t *testing.T) {
	rec := mustLoadRecord(t, "a")
	inv := inventoryBytes(t)
	bad := bytes.Replace(inv, []byte(",IT,"), []byte(",XX,"), 1)
	if bytes.Equal(bad, inv) {
		t.Fatal("test input has no IT row to break")
	}
	sig, err := SignInventory(bad, rec, custodianPriv, at)
	if !errors.Is(err, ErrInventorySig) || sig != nil {
		t.Fatalf("sig = %d bytes, err = %v, want ErrInventorySig and no signature", len(sig), err)
	}
}

func TestLoadInventory_ErrorsCarryNoInputBytes(t *testing.T) {
	rec := mustLoadRecord(t, "a")
	inv := inventoryBytes(t)
	sig := mustSignInventory(t, inv, rec)
	hostile := bytes.Replace(inv, []byte("HMI-02"), []byte("a\nb\u202ec"), 1)
	if bytes.Equal(hostile, inv) {
		t.Fatal("test input has no HMI-02 row")
	}
	err := refusalOf(t, hostile, sig, rec, ErrInventoryChanged)
	if strings.Contains(err.Error(), "a\nb") || strings.Contains(err.Error(), "\u202e") {
		t.Fatalf("error carries input bytes: %q", err.Error())
	}
}

func FuzzLoadInventorySig(f *testing.F) {
	rec := mustLoadRecord(f, "a")
	inv := inventoryBytes(f)
	sig, err := SignInventory(inv, rec, custodianPriv, at)
	if err != nil {
		f.Fatal(err)
	}
	psig, err := SignPeople(peopleCSV(), rec, custodianPriv, at)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(sig)
	f.Add(psig)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, s []byte) {
		got, err := LoadInventory(inv, s, rec)
		if err != nil {
			if got != nil {
				t.Fatal("a refused load returned an inventory")
			}
			return
		}
		// An accepted signature must open to the one canonical body.
		body, _, oerr := envelope.Open(InventoryDomain, s, MaxInventorySigBytes, func(id string) (ed25519.PublicKey, bool) {
			return rec.custodianKey(), id == rec.CustodianKeyID
		})
		if oerr != nil {
			t.Fatalf("accepted a signature that does not open: %v", oerr)
		}
		var b inventorySigBody
		if err := json.Unmarshal(body, &b, json.RejectUnknownMembers(true)); err != nil {
			t.Fatal(err)
		}
		b.SignedAt = b.SignedAt.UTC()
		again, err := json.Marshal(b, json.Deterministic(true))
		if err != nil || !bytes.Equal(again, body) {
			t.Fatal("accepted a body that does not re-marshal to the same bytes")
		}
		if got.SHA256() != sha256Hex(inv) {
			t.Fatal("inventory hash differs from the signed hash")
		}
	})
}
