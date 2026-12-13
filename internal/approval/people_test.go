package approval

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/oit-cyber/fiach/internal/envelope"
)

// seedKey makes a deterministic key, so the fixture never changes.
func seedKey(b byte) ed25519.PublicKey {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
	return ed25519.PublicKey(priv[ed25519.SeedSize:])
}

func row(name, roles string, pub ed25519.PublicKey) string {
	return fmt.Sprintf("%s,%s,%s,%s\n", envelope.KeyID(pub), name, roles, hex.EncodeToString(pub))
}

var logKey = seedKey(0x7f)

func logLine(k ed25519.PublicKey) string { return "log_key," + hex.EncodeToString(k) + "\n" }

var head = "format,fiach.people.v1\n" + logLine(logKey) + "key_id,person,roles,public_key_hex\n"

func TestLoadPeople_ReadsFixture(t *testing.T) {
	data, err := os.ReadFile("testdata/people_v1.csv")
	if err != nil {
		t.Fatal(err)
	}
	p, err := LoadPeople(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	alex, ok := p.Key(envelope.KeyID(seedKey(1)))
	if !ok || alex.Name != "Alex Operator" || alex.Roles != RoleOperator || !alex.Public.Equal(seedKey(1)) {
		t.Errorf("alex = %+v ok=%v", alex, ok)
	}
	sam, ok := p.Key(envelope.KeyID(seedKey(2)))
	if !ok || sam.Name != "Sam Approver" || sam.Roles != RoleApprover {
		t.Errorf("sam = %+v ok=%v", sam, ok)
	}
	if !alex.Roles.Has(RoleOperator) || alex.Roles.Has(RoleApprover) {
		t.Error("Has is wrong for operator")
	}
	if _, ok := p.Key("nope"); ok {
		t.Error("unknown key found")
	}
	sum := sha256.Sum256(data)
	if p.SHA256() != hex.EncodeToString(sum[:]) {
		t.Errorf("SHA256 = %s", p.SHA256())
	}
}

func TestLoadPeople_AcceptsBothRoles(t *testing.T) {
	// Positive control for the reject table: a good list loads.
	p, err := LoadPeople(strings.NewReader(head + row("Both", "operator+approver", seedKey(3))))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := p.Key(envelope.KeyID(seedKey(3))); !got.Roles.Has(RoleOperator | RoleApprover) {
		t.Errorf("roles = %v", got.Roles)
	}
}

func TestLoadPeople_AcceptsOneNameOnTwoKeys(t *testing.T) {
	// Positive control for the case-fold reject: the same bytes are one person.
	in := head + row("Alex Operator", "operator", seedKey(1)) + row("Alex Operator", "approver", seedKey(2))
	p, err := LoadPeople(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if !p.LogKey().Equal(logKey) {
		t.Error("LogKey does not match the log_key line")
	}
}

func TestLoadPeople_RejectsWholeFile(t *testing.T) {
	good := row("Alex Operator", "operator", seedKey(1))
	k2 := seedKey(2)
	many := head
	for i := 0; i < MaxPeople+1; i++ {
		seed := make([]byte, ed25519.SeedSize)
		seed[0], seed[1] = byte(i), byte(i>>8)
		pub := ed25519.PublicKey(ed25519.NewKeyFromSeed(seed)[ed25519.SeedSize:])
		many += row("P", "operator", pub)
	}
	badID := fmt.Sprintf("%s,Sam,operator,%s\n", strings.Repeat("0", 64), hex.EncodeToString(k2))
	upper := fmt.Sprintf("%s,Sam,operator,%s\n", envelope.KeyID(k2), strings.ToUpper(hex.EncodeToString(k2)))
	cases := map[string]string{
		"over size":       head + good + "#" + strings.Repeat("x", MaxPeopleBytes),
		"over MaxPeople":  many,
		"wrong format":    "format,fiach.people.v2\n" + logLine(logKey) + "key_id,person,roles,public_key_hex\n" + good,
		"wrong header":    "format,fiach.people.v1\n" + logLine(logKey) + "key_id,name,roles,public_key_hex\n" + good,
		"key_id mismatch": head + good + badID,
		"duplicate":       head + good + good,
		"empty name":      head + good + row("", "operator", k2),
		"long name":       head + good + row(strings.Repeat("a", 65), "operator", k2),
		"rlo name":        head + good + row("Sam\u202e", "operator", k2),
		"control name":    head + good + row("Sam\x01", "operator", k2),
		"unknown role":    head + good + row("Sam", "admin", k2),
		"repeated role":   head + good + row("Sam", "operator+operator", k2),
		"uppercase key":   head + good + upper,
		"short key":       head + good + fmt.Sprintf("%s,Sam,operator,abcd\n", envelope.KeyID(k2)),
		"log key listed":  head + good + row("Sam", "approver", logKey),
		"extra column":    head + good + strings.TrimSuffix(row("Sam", "approver", k2), "\n") + ",x\n",
		"bare quote":      head + good + "a,b\"c,d,e\n",
		"empty list":      head,
		"no log_key":      "format,fiach.people.v1\nkey_id,person,roles,public_key_hex\n" + good,
		"short log_key":   "format,fiach.people.v1\nlog_key,abcd\nkey_id,person,roles,public_key_hex\n" + good,
		"upper log_key":   "format,fiach.people.v1\nlog_key," + strings.ToUpper(hex.EncodeToString(logKey)) + "\nkey_id,person,roles,public_key_hex\n" + good,
		"leading space":   head + good + row(" Sam", "operator", k2),
		"trailing space":  head + good + row("Sam ", "operator", k2),
		"double space":    head + good + row("Sam  X", "operator", k2),
		"case-fold names": head + good + row("alex operator", "operator", k2),
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			p, err := LoadPeople(strings.NewReader(in))
			if err == nil || p != nil {
				t.Fatalf("accepted: p=%v err=%v", p, err)
			}
		})
	}
}

func TestLoadPeople_ErrorsDoNotCopyInput(t *testing.T) {
	in := head + row("SECRET\u202e", "operator", seedKey(1))
	_, err := LoadPeople(strings.NewReader(in))
	if err == nil {
		t.Fatal("accepted a bad name")
	}
	if strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "\u202e") {
		t.Errorf("error copies input: %q", err)
	}
	// Positive control: the error does name the line.
	if !strings.Contains(err.Error(), "line 4") {
		t.Errorf("error does not name the line: %q", err)
	}
}

func FuzzLoadPeople(f *testing.F) {
	seed, err := os.ReadFile("testdata/people_v1.csv")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	// A log_key line and an unterminated quote in the first data row.
	f.Add([]byte(head + "34750f98bd59fcfc946da45aaabe933be154a4b5094e1c4abf42866505f3c97e,\"Alex Operator,operator,8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := LoadPeople(bytes.NewReader(data))
		if err != nil {
			if p != nil {
				t.Fatal("partial list with error")
			}
			return
		}
		if len(p.byKey) == 0 || len(p.byKey) > MaxPeople {
			t.Fatalf("accepted %d people", len(p.byKey))
		}
		folded := map[string]string{}
		for id, person := range p.byKey {
			got, ok := p.Key(id)
			if !ok || got.KeyID != id || envelope.KeyID(got.Public) != id {
				t.Fatalf("key %q inconsistent", id)
			}
			if !validName(person.Name) {
				t.Fatalf("accepted a bad name %q", person.Name)
			}
			if person.Roles == 0 {
				t.Fatalf("person %q has no role", person.Name)
			}
			if person.Public.Equal(p.LogKey()) {
				t.Fatal("a person holds the log key")
			}
			f := asciiFold(person.Name)
			if prev, seen := folded[f]; seen && prev != person.Name {
				t.Fatalf("names %q and %q differ only by case", prev, person.Name)
			}
			folded[f] = person.Name
		}
	})
}

// The doc comment of LoadPeople does not name CRLF line ends or blank lines.
// These tests pin what the reader does now. A change needs a ruling, because
// the people list is a signed trust file.
func TestLoadPeople_AcceptsCRLFLineEnds(t *testing.T) {
	in := strings.ReplaceAll(head+row("Alex Operator", "operator", seedKey(1))+row("Sam Approver", "approver", seedKey(2)), "\n", "\r\n")
	p, err := LoadPeople(strings.NewReader(in))
	if err != nil {
		t.Fatalf("refused CRLF list: %v", err)
	}
	if got, ok := p.Key(envelope.KeyID(seedKey(1))); !ok || got.Name != "Alex Operator" {
		t.Errorf("CRLF row read as %+v ok=%v", got, ok)
	}
	if _, ok := p.Key(envelope.KeyID(seedKey(2))); !ok {
		t.Error("second CRLF row missing")
	}
}

func TestLoadPeople_BlankLines(t *testing.T) {
	alex := row("Alex Operator", "operator", seedKey(1))
	sam := row("Sam Approver", "approver", seedKey(2))
	cases := map[string]string{
		"blank line between rows": head + alex + "\n" + sam,
		"blank last line":         head + alex + sam + "\n",
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			p, err := LoadPeople(strings.NewReader(in))
			if err != nil {
				t.Fatalf("refused blank line: %v", err)
			}
			if _, ok := p.Key(envelope.KeyID(seedKey(2))); !ok {
				t.Error("row after the blank line is missing")
			}
		})
	}
}
