package trust

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/oit-cyber/fiach/internal/envelope"
	"github.com/oit-cyber/fiach/internal/sshsig/sshsigtest"
)

func seedPriv(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
}

func pubOf(k ed25519.PrivateKey) ed25519.PublicKey {
	return ed25519.PublicKey(k[ed25519.SeedSize:])
}

var (
	releasePriv   = seedPriv(0x01)
	custodianPriv = seedPriv(0x02)
	operatorPriv  = seedPriv(0x03)
	logPriv       = seedPriv(0x04)
	otherPriv     = seedPriv(0x05)
	at            = time.Date(2026, 12, 13, 1, 2, 3, 0, time.UTC)
)

func row(name, roles string, pub ed25519.PublicKey) string {
	return fmt.Sprintf("%s,%s,%s,%s\n", envelope.KeyID(pub), name, roles, hex.EncodeToString(pub))
}

func peopleCSV() []byte {
	return []byte("format,fiach.people.v1\nlog_key," + hex.EncodeToString(pubOf(logPriv)) +
		"\nkey_id,person,roles,public_key_hex\n" + row("Alex Operator", "operator", pubOf(operatorPriv)))
}

// mustRecord makes a record for id and returns its bytes and release signature.
func mustRecord(t testing.TB, id string) ([]byte, []byte) {
	t.Helper()
	raw, err := MakeRecord(id, "Acme Water", pubOf(custodianPriv), at)
	if err != nil {
		t.Fatal(err)
	}
	return raw, sshsigtest.Sign(t, releasePriv, RecordNamespace, raw)
}

func mustLoadRecord(t testing.TB, id string) Record {
	t.Helper()
	raw, sig := mustRecord(t, id)
	rec, _, err := LoadRecord(raw, sig, pubOf(releasePriv))
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

func TestMakeRecord(t *testing.T) {
	a, err := MakeRecord("acme-1", "Acme Water", pubOf(custodianPriv), at)
	if err != nil {
		t.Fatal(err)
	}
	b, err := MakeRecord("acme-1", "Acme Water", pubOf(custodianPriv), at.In(time.FixedZone("x", 36000)))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Errorf("bytes differ with the zone: %s vs %s", a, b)
	}
	want := `{"format":"fiach.customer.v1","customer_id":"acme-1","customer_name":"Acme Water","custodian_public_key":"` +
		hex.EncodeToString(pubOf(custodianPriv)) + `","custodian_key_id":"` + envelope.KeyID(pubOf(custodianPriv)) +
		`","issued_at":"2026-12-13T01:02:03Z"}`
	if string(a) != want {
		t.Errorf("canonical bytes:\n got %s\nwant %s", a, want)
	}
	for _, id := range []string{"Acme", "a_b", strings.Repeat("a", 65), ""} {
		if _, err := MakeRecord(id, "Acme", pubOf(custodianPriv), at); err == nil {
			t.Errorf("accepted id %q", id)
		}
	}
	for _, name := range []string{"a\x01b", "", strings.Repeat("n", 129), "a\u202eb", "\u0410cme", "e\u0301", "caf\u00e9"} {
		if _, err := MakeRecord("a", name, pubOf(custodianPriv), at); err == nil {
			t.Errorf("accepted name %q", name)
		}
	}
	// Positive control: printable ASCII with a space is accepted.
	if _, err := MakeRecord("a", "Acme Water ~!", pubOf(custodianPriv), at); err != nil {
		t.Errorf("refused a printable ASCII name: %v", err)
	}
	if _, err := MakeRecord("a", "A", ed25519.PublicKey{1}, at); err == nil {
		t.Error("accepted a short key")
	}
}

func TestLoadRecord_Refuses(t *testing.T) {
	good, goodSig := mustRecord(t, "a")
	rel := pubOf(releasePriv)
	sign := func(b []byte) ([]byte, []byte) { return b, sshsigtest.Sign(t, releasePriv, RecordNamespace, b) }
	swap := func(old, repl string) []byte {
		if !bytes.Contains(good, []byte(old)) {
			t.Fatalf("fixture lacks %q", old)
		}
		return bytes.Replace(good, []byte(old), []byte(repl), 1)
	}
	cases := map[string]struct {
		raw, sig []byte
		key      ed25519.PublicKey
		want     error
	}{}
	add := func(name string, raw []byte, key ed25519.PublicKey, want error) {
		r, s := sign(raw)
		cases[name] = struct {
			raw, sig []byte
			key      ed25519.PublicKey
			want     error
		}{r, s, key, want}
	}
	add("unknown member", append(bytes.TrimSuffix(good, []byte("}")), []byte(`,"x":1}`)...), rel, ErrRecord)
	add("spacing", swap(`"format":`, `"format": `), rel, ErrRecord)
	add("wrong format", swap("fiach.customer.v1", "fiach.customer.v2"), rel, ErrRecord)
	add("key id mismatch", swap(envelope.KeyID(pubOf(custodianPriv)), envelope.KeyID(pubOf(otherPriv))), rel, ErrRecord)
	add("non-UTC time", swap(`2026-12-13T01:02:03Z`, `2026-12-13T11:02:03+10:00`), rel, ErrRecord)
	add("zero offset", swap(`2026-12-13T01:02:03Z`, `2026-12-13T01:02:03+00:00`), rel, ErrRecord)
	add("not json", []byte("nope"), rel, ErrRecord)
	add("bad id", swap(`"customer_id":"a"`, `"customer_id":"A"`), rel, ErrRecord)
	cases["other signer"] = struct {
		raw, sig []byte
		key      ed25519.PublicKey
		want     error
	}{good, sshsigtest.Sign(t, otherPriv, RecordNamespace, good), rel, ErrRecord}
	cases["wrong message"] = struct {
		raw, sig []byte
		key      ed25519.PublicKey
		want     error
	}{append(append([]byte{}, good...), ' '), goodSig, rel, ErrRecord}
	cases["no release key"] = struct {
		raw, sig []byte
		key      ed25519.PublicKey
		want     error
	}{good, goodSig, nil, ErrNoReleaseKey}
	cases["empty release key"] = struct {
		raw, sig []byte
		key      ed25519.PublicKey
		want     error
	}{good, goodSig, ed25519.PublicKey{}, ErrNoReleaseKey}

	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, _, err := LoadRecord(c.raw, c.sig, c.key)
			if err == nil || !errorsIs(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
		})
	}

	// Positive control: the unmodified record loads.
	rec, sum, err := LoadRecord(good, goodSig, rel)
	if err != nil {
		t.Fatalf("valid record refused: %v", err)
	}
	if rec.CustomerID != "a" || len(sum) != 64 {
		t.Errorf("rec = %+v sum = %q", rec, sum)
	}
}

// A valid canonical record is under 4 KiB, so the test lowers the limit. Only
// the size rule can refuse a record that is canonical and validly signed.
func TestLoadRecord_RefusesOverSize(t *testing.T) {
	good, sig := mustRecord(t, "a")
	rel := pubOf(releasePriv)
	if _, _, err := loadRecord(good, sig, rel, len(good)); err != nil {
		t.Fatalf("record at the limit refused: %v", err)
	}
	if _, _, err := loadRecord(good, sig, rel, len(good)-1); !errorsIs(err, ErrRecord) {
		t.Fatalf("err = %v, want ErrRecord", err)
	}
}

func TestLoadRecord_RefusesReleaseNamespace(t *testing.T) {
	good, _ := mustRecord(t, "a")
	sig := sshsigtest.Sign(t, releasePriv, "fiach-release@oit-cyber", good)
	if _, _, err := LoadRecord(good, sig, pubOf(releasePriv)); !errorsIs(err, ErrRecord) {
		t.Fatalf("err = %v, want ErrRecord", err)
	}
}

func TestSignPeople_RefusesOtherKey(t *testing.T) {
	rec := mustLoadRecord(t, "a")
	if _, err := SignPeople(peopleCSV(), rec, operatorPriv, at); !errorsIs(err, ErrPeopleSig) {
		t.Fatalf("err = %v, want ErrPeopleSig", err)
	}
	// Positive control: the custodian key signs.
	if _, err := SignPeople(peopleCSV(), rec, custodianPriv, at); err != nil {
		t.Fatalf("custodian refused: %v", err)
	}
	// A list that does not parse is not signed.
	if _, err := SignPeople([]byte("junk"), rec, custodianPriv, at); err == nil {
		t.Fatal("signed an unparseable list")
	}
}

func chain(t *testing.T, id string) (people, psig, rec, rsig []byte) {
	t.Helper()
	rec, rsig = mustRecord(t, id)
	r := mustLoadRecord(t, id)
	people = peopleCSV()
	psig, err := SignPeople(people, r, custodianPriv, at)
	if err != nil {
		t.Fatal(err)
	}
	return people, psig, rec, rsig
}

func mustSeal(t *testing.T, key ed25519.PrivateKey, body peopleSigBody) []byte {
	t.Helper()
	b, err := envelope.Seal(PeopleDomain, key, body)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestLoad_Chain(t *testing.T) {
	people, psig, rec, rsig := chain(t, "a")
	c, err := Load(people, psig, rec, rsig, pubOf(releasePriv))
	if err != nil {
		t.Fatal(err)
	}
	if c.Customer.CustomerID != "a" {
		t.Errorf("customer = %q", c.Customer.CustomerID)
	}
	if c.People.SHA256() != sha256Hex(people) {
		t.Errorf("people hash = %q", c.People.SHA256())
	}
	if c.RecordSHA256 != sha256Hex(rec) {
		t.Errorf("record hash = %q", c.RecordSHA256)
	}
	if _, err := Load(people, psig, rec, rsig, nil); !errorsIs(err, ErrNoReleaseKey) {
		t.Errorf("nil key err = %v", err)
	}
	if _, err := Load(people, psig, rec, rsig, pubOf(otherPriv)); !errorsIs(err, ErrRecord) {
		t.Errorf("wrong release key err = %v", err)
	}
	if _, err := Load(people, nil, rec, rsig, pubOf(releasePriv)); !errorsIs(err, ErrPeopleSig) {
		t.Errorf("no people sig err = %v", err)
	}
}

func TestLoad_RefusesChangedPeopleBytes(t *testing.T) {
	people, psig, rec, rsig := chain(t, "a")
	rel := pubOf(releasePriv)
	crlf := bytes.ReplaceAll(people, []byte("\n"), []byte("\r\n"))
	extra := append(append([]byte{}, people...), row("Sam Approver", "approver", pubOf(otherPriv))...)
	for name, p := range map[string][]byte{"crlf": crlf, "extra row": extra} {
		// Positive control for the change: the changed list is itself valid.
		if _, err := Load(p, mustSign(t, p, "a"), rec, rsig, rel); err != nil {
			t.Fatalf("%s: changed list is not a valid list: %v", name, err)
		}
		if _, err := Load(p, psig, rec, rsig, rel); !errorsIs(err, ErrPeopleChanged) {
			t.Errorf("%s: err = %v, want ErrPeopleChanged", name, err)
		}
	}
}

func mustSign(t *testing.T, people []byte, id string) []byte {
	t.Helper()
	s, err := SignPeople(people, mustLoadRecord(t, id), custodianPriv, at)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestLoad_RefusesOtherCustomer(t *testing.T) {
	people, _, recA, rsigA := chain(t, "a")
	psigB := mustSign(t, people, "b")
	if _, err := Load(people, psigB, recA, rsigA, pubOf(releasePriv)); !errorsIs(err, ErrCustomerMismatch) {
		t.Fatalf("err = %v, want ErrCustomerMismatch", err)
	}
}

func TestLoad_RefusesOperatorSignedList(t *testing.T) {
	people, _, rec, rsig := chain(t, "a")
	r := mustLoadRecord(t, "a")
	// Sign with the operator key by building the envelope directly.
	body := peopleSigBody{Format: PeopleSigFormat, CustomerID: r.CustomerID, PeopleSHA256: sha256Hex(people), SignedAt: at}
	forged, err := envelope.Seal(PeopleDomain, operatorPriv, body)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Load(people, forged, rec, rsig, pubOf(releasePriv)); !errorsIs(err, ErrPeopleSig) {
		t.Fatalf("err = %v, want ErrPeopleSig", err)
	}
	// Positive control: the same body under the custodian key loads.
	ok := mustSeal(t, custodianPriv, body)
	if _, err := Load(people, ok, rec, rsig, pubOf(releasePriv)); err != nil {
		t.Fatalf("custodian-signed body refused: %v", err)
	}
	// A non-UTC signed_at is refused.
	body.SignedAt = at.In(time.FixedZone("x", 36000))
	bad := mustSeal(t, custodianPriv, body)
	if _, err := Load(people, bad, rec, rsig, pubOf(releasePriv)); !errorsIs(err, ErrPeopleSig) {
		t.Fatalf("non-UTC err = %v, want ErrPeopleSig", err)
	}
	// A wrong format is refused.
	body.SignedAt = at
	body.Format = "fiach.people-sig.v0"
	bad = mustSeal(t, custodianPriv, body)
	if _, err := Load(people, bad, rec, rsig, pubOf(releasePriv)); !errorsIs(err, ErrPeopleSig) {
		t.Fatalf("format err = %v, want ErrPeopleSig", err)
	}
}

func TestLoad_ErrorsCarryNoInput(t *testing.T) {
	people, psig, rec, rsig := chain(t, "a")
	_, err := Load(append(people, "SECRETROW"...), psig, rec, rsig, pubOf(releasePriv))
	if err == nil || strings.Contains(err.Error(), "SECRETROW") {
		t.Fatalf("err = %v", err)
	}
}

func FuzzLoadRecord(f *testing.F) {
	raw, err := MakeRecord("a", "Acme", pubOf(custodianPriv), at)
	if err != nil {
		f.Fatal(err)
	}
	sig := sshsigtest.Sign(f, releasePriv, RecordNamespace, raw)
	f.Add(raw, sig)
	f.Add([]byte("{}"), sig)
	rel := pubOf(releasePriv)
	f.Fuzz(func(t *testing.T, r, s []byte) {
		rec, sum, err := LoadRecord(r, s, rel)
		if err != nil {
			return
		}
		if !bytes.Equal(r, raw) || sum != sha256Hex(raw) || rec.CustomerID != "a" {
			t.Fatal("accepted a record that is not the valid seed")
		}
	})
}

func FuzzLoadPeopleSig(f *testing.F) {
	rawRec, err := MakeRecord("a", "Acme", pubOf(custodianPriv), at)
	if err != nil {
		f.Fatal(err)
	}
	recSig := sshsigtest.Sign(f, releasePriv, RecordNamespace, rawRec)
	rec, _, err := LoadRecord(rawRec, recSig, pubOf(releasePriv))
	if err != nil {
		f.Fatal(err)
	}
	people := peopleCSV()
	psig, err := SignPeople(people, rec, custodianPriv, at)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(people, psig)
	rel := pubOf(releasePriv)
	f.Fuzz(func(t *testing.T, p, s []byte) {
		c, err := Load(p, s, rawRec, recSig, rel)
		if err != nil {
			return
		}
		if !bytes.Equal(p, people) || !bytes.Equal(s, psig) || c.Customer.CustomerID != "a" {
			t.Fatal("accepted a list that is not the valid seed")
		}
	})
}

// openPeopleSig must refuse a validly signed `null` body with ErrPeopleSig.
func TestOpenPeopleSig_RefusesSignedNullBody(t *testing.T) {
	rec := mustLoadRecord(t, "acme-water")
	// Positive control: a good body signed by the same key opens.
	good := mustSeal(t, custodianPriv, peopleSigBody{
		Format: PeopleSigFormat, CustomerID: rec.CustomerID, PeopleSHA256: strings.Repeat("a", 64), SignedAt: at,
	})
	if _, err := openPeopleSig(good, rec); err != nil {
		t.Fatalf("control: %v", err)
	}
	null, err := envelope.Seal(PeopleDomain, custodianPriv, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openPeopleSig(null, rec); !errors.Is(err, ErrPeopleSig) {
		t.Fatalf("err = %v, want ErrPeopleSig", err)
	}
}
