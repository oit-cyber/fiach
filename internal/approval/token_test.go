package approval

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/oit-cyber/fiach/internal/envelope"
)

func privKey(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
}

func pubOf(k ed25519.PrivateKey) ed25519.PublicKey { return ed25519.PublicKey(k[ed25519.SeedSize:]) }

// Fixed seeds. Alex2 is a second key for Alex with the approver role.
var (
	kAlex  = privKey(0x11)
	kSam   = privKey(0x12)
	kAlex2 = privKey(0x13)
	kKim   = privKey(0x14)
	kNone  = privKey(0x15) // not in the list
)

func tokenPeople(t testing.TB) *People {
	t.Helper()
	csv := head +
		row("Alex", "operator", pubOf(kAlex)) +
		row("Sam", "approver", pubOf(kSam)) +
		row("Alex", "approver", pubOf(kAlex2)) +
		row("Kim", "operator+approver", pubOf(kKim))
	p, err := LoadPeople(strings.NewReader(csv))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func personOf(t *testing.T, p *People, k ed25519.PrivateKey) Person {
	t.Helper()
	person, ok := p.Key(envelope.KeyID(pubOf(k)))
	if !ok {
		t.Fatal("person missing")
	}
	return person
}

var t0 = time.Date(2026, 12, 13, 1, 0, 0, 0, time.UTC)

func goodRequest() Request {
	return Request{
		RequestID: strings.Repeat("a1", 16), PlanHash: strings.Repeat("b2", 32),
		Action: "kill-process", AssetID: "host-01",
		Target: Target{
			Kind: "process", PID: 4242,
			ProcessStart: time.Date(2026, 12, 12, 23, 0, 0, 123, time.UTC),
		},
		EvidenceHash: strings.Repeat("c3", 32), PolicyHash: strings.Repeat("d4", 32),
		PeopleSHA256: strings.Repeat("e5", 32), InventorySHA256: strings.Repeat("f6", 32),
		CustomerID: "acme-water", CustomerSHA256: strings.Repeat("a7", 32),
	}
}

func signGood(t *testing.T, k ed25519.PrivateKey) []byte {
	t.Helper()
	raw, err := Sign(goodRequest(), "CHG-1001", k, t0, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestVerify_Accepts(t *testing.T) {
	p := tokenPeople(t)
	raw := signGood(t, kSam)
	tok, err := Verify(raw, p, goodRequest(), personOf(t, p, kAlex), t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	want := goodRequest()
	if tok.RequestID != want.RequestID || tok.Target.PID != 4242 ||
		!tok.Target.ProcessStart.Equal(want.Target.ProcessStart) {
		t.Errorf("request = %+v", tok.Request)
	}
	if tok.Format != "fiach.approval.v1" || tok.ChangeTicket != "CHG-1001" ||
		tok.ApproverKeyID != envelope.KeyID(pubOf(kSam)) ||
		!tok.NotBefore.Equal(t0) || !tok.NotAfter.Equal(t0.Add(time.Hour)) {
		t.Errorf("token = %+v", tok)
	}
	body, _, err := envelope.Open(TokenDomain, raw, MaxTokenBytes, func(string) (ed25519.PublicKey, bool) { return pubOf(kSam), true })
	if err != nil {
		t.Fatal(err)
	}
	if tok.SHA256 != envelope.Hash(TokenDomain, body) {
		t.Errorf("SHA256 = %s", tok.SHA256)
	}
}

func TestVerify_Refuses(t *testing.T) {
	p := tokenPeople(t)
	alex, kim := personOf(t, p, kAlex), personOf(t, p, kKim)
	now := t0.Add(time.Minute)

	cases := []struct {
		name     string
		signer   ed25519.PrivateKey
		operator Person
		want     Request
		now      time.Time
		err      error
		text     string
	}{
		{"alex second key", kAlex2, alex, goodRequest(), now, ErrSamePerson, ""},
		{"kim is operator", kKim, kim, goodRequest(), now, ErrSamePerson, ""},
		{"operator-only key", kAlex, kim, goodRequest(), now, ErrNotApprover, ""},
		{"key not in list", kNone, alex, goodRequest(), now, envelope.ErrUnknownKey, ""},
		{"after not_after", kSam, alex, goodRequest(), t0.Add(time.Hour + time.Nanosecond), ErrOutsideWindow, "not_after"},
	}
	mutations := []struct {
		field string
		f     func(*Request)
	}{
		{"request_id", func(r *Request) { r.RequestID = "x" }},
		{"plan_hash", func(r *Request) { r.PlanHash = "x" }},
		{"action", func(r *Request) { r.Action = "isolate-host" }},
		{"asset_id", func(r *Request) { r.AssetID = "host-02" }},
		{"target.kind", func(r *Request) { r.Target.Kind = "file" }},
		{"target.pid", func(r *Request) { r.Target.PID++ }},
		{"target.process_start", func(r *Request) { r.Target.ProcessStart = r.Target.ProcessStart.Add(time.Nanosecond) }},
		{"target.file_path", func(r *Request) { r.Target.FilePath = "/tmp/x" }},
		{"target.file_sha256", func(r *Request) { r.Target.FileSHA256 = "x" }},
		{"evidence_hash", func(r *Request) { r.EvidenceHash = "x" }},
		{"policy_hash", func(r *Request) { r.PolicyHash = "x" }},
		{"people_sha256", func(r *Request) { r.PeopleSHA256 = "x" }},
		{"inventory_sha256", func(r *Request) { r.InventorySHA256 = "x" }},
		{"customer_id", func(r *Request) { r.CustomerID = "other" }},
		{"customer_sha256", func(r *Request) { r.CustomerSHA256 = "x" }},
	}
	for _, m := range mutations {
		w := goodRequest()
		m.f(&w)
		cases = append(cases, struct {
			name     string
			signer   ed25519.PrivateKey
			operator Person
			want     Request
			now      time.Time
			err      error
			text     string
		}{"mismatch " + m.field, kSam, alex, w, now, ErrMismatch, m.field})
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			raw := signGood(t, c.signer)
			_, err := Verify(raw, p, c.want, c.operator, c.now)
			if !errors.Is(err, c.err) {
				t.Fatalf("err = %v, want %v", err, c.err)
			}
			if c.text != "" && !strings.Contains(err.Error(), c.text) {
				t.Errorf("error %q does not name %q", err, c.text)
			}
		})
	}
}

// A token for customer b must not pass against a plan for customer a. The
// positive control is the same token against its own customer.
func TestVerify_RefusesOtherCustomer(t *testing.T) {
	p := tokenPeople(t)
	alex := personOf(t, p, kAlex)
	now := t0.Add(time.Minute)

	forB := goodRequest()
	forB.CustomerID = "b"
	raw, err := Sign(forB, "CHG-1001", kSam, t0, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(raw, p, forB, alex, now); err != nil {
		t.Fatalf("control: token for its own customer refused: %v", err)
	}
	forA := goodRequest()
	forA.CustomerID = "a"
	_, err = Verify(raw, p, forA, alex, now)
	if !errors.Is(err, ErrMismatch) || !strings.Contains(err.Error(), "customer_id") {
		t.Fatalf("err = %v, want ErrMismatch naming customer_id", err)
	}
	// The same ID with another record hash is also refused.
	other := forB
	other.CustomerSHA256 = strings.Repeat("00", 32)
	_, err = Verify(raw, p, other, alex, now)
	if !errors.Is(err, ErrMismatch) || !strings.Contains(err.Error(), "customer_sha256") {
		t.Fatalf("err = %v, want ErrMismatch naming customer_sha256", err)
	}
}

func TestVerify_NotYetValid(t *testing.T) {
	p := tokenPeople(t)
	_, err := Verify(signGood(t, kSam), p, goodRequest(), personOf(t, p, kAlex), t0.Add(-time.Second))
	if !errors.Is(err, ErrOutsideWindow) || !strings.Contains(err.Error(), "not_before") {
		t.Fatalf("err = %v", err)
	}
}

func TestSign_Refuses(t *testing.T) {
	cases := []struct {
		name   string
		ticket string
		d      time.Duration
	}{
		{"zero", "CHG-1", 0},
		{"negative", "CHG-1", -time.Second},
		{"over max", "CHG-1", MaxWindow + 1},
		{"empty ticket", "", time.Hour},
		{"long ticket", strings.Repeat("a", 65), time.Hour},
		{"control byte", "CHG\n1", time.Hour},
		{"non-ASCII", "CHG-\xc3\xa9", time.Hour},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if raw, err := Sign(goodRequest(), c.ticket, kSam, t0, c.d); err == nil || raw != nil {
				t.Fatalf("raw = %q err = %v", raw, err)
			}
		})
	}
	// Positive control: the edges of the limits are accepted.
	if _, err := Sign(goodRequest(), strings.Repeat("a", 64), kSam, t0, MaxWindow); err != nil {
		t.Fatalf("edge values refused: %v", err)
	}
}

func goodBody() tokenBody {
	r := goodRequest()
	return tokenBody{
		Format: tokenFormat, RequestID: r.RequestID, PlanHash: r.PlanHash,
		Action: r.Action, AssetID: r.AssetID, Target: r.Target,
		EvidenceHash: r.EvidenceHash, PolicyHash: r.PolicyHash,
		PeopleSHA256: r.PeopleSHA256, InventorySHA256: r.InventorySHA256,
		CustomerID: r.CustomerID, CustomerSHA256: r.CustomerSHA256,
		ChangeTicket: "CHG-1", ApproverKeyID: envelope.KeyID(pubOf(kSam)),
		NotBefore: t0, NotAfter: t0.Add(time.Hour),
	}
}

func TestVerify_ChecksWindowInBody(t *testing.T) {
	p := tokenPeople(t)
	alex := personOf(t, p, kAlex)
	b := goodBody()
	b.NotAfter = t0.Add(5 * time.Hour)
	raw, err := envelope.Seal(TokenDomain, kSam, b)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(raw, p, goodRequest(), alex, t0.Add(time.Minute)); !errors.Is(err, ErrOutsideWindow) {
		t.Fatalf("err = %v", err)
	}
	// Positive control: the same body with a 4 h window is accepted.
	b.NotAfter = t0.Add(MaxWindow)
	raw, err = envelope.Seal(TokenDomain, kSam, b)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(raw, p, goodRequest(), alex, t0.Add(time.Minute)); err != nil {
		t.Fatalf("control refused: %v", err)
	}
}

// frame builds an envelope around body bytes that Seal would not write.
func frame(body []byte, key ed25519.PrivateKey) []byte {
	sig := ed25519.Sign(key, append([]byte(TokenDomain), body...))
	return []byte(`{"body":` + string(body) + `,"key_id":"` + envelope.KeyID(pubOf(key)) +
		`","sig":"` + base64.StdEncoding.EncodeToString(sig) + `"}` + "\n")
}

func TestVerify_RefusesNonCanonicalBody(t *testing.T) {
	p := tokenPeople(t)
	alex := personOf(t, p, kAlex)
	now := t0.Add(time.Minute)
	canon, err := json.Marshal(goodBody(), json.Deterministic(true))
	if err != nil {
		t.Fatal(err)
	}
	// Positive control: the canonical body in the same hand-built frame passes.
	if _, err := Verify(frame(canon, kSam), p, goodRequest(), alex, now); err != nil {
		t.Fatalf("control refused: %v", err)
	}
	cases := map[string][]byte{
		"extra space":    bytes.Replace(canon, []byte(`"format":`), []byte(`"format": `), 1),
		"unknown member": []byte(string(canon[:len(canon)-1]) + `,"extra":1}`),
		"duplicate":      []byte(string(canon[:len(canon)-1]) + `,"action":"kill-process"}`),
		"missing member": bytes.Replace(canon, []byte(`"change_ticket":"CHG-1",`), nil, 1),
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if bytes.Equal(body, canon) {
				t.Fatal("mutation changed nothing")
			}
			_, err := Verify(frame(body, kSam), p, goodRequest(), alex, now)
			if !errors.Is(err, envelope.ErrMalformed) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestVerify_RefusesBodyKeyMismatch(t *testing.T) {
	p := tokenPeople(t)
	b := goodBody()
	b.ApproverKeyID = envelope.KeyID(pubOf(kKim)) // Sam signs a body that names Kim
	raw, err := envelope.Seal(TokenDomain, kSam, b)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Verify(raw, p, goodRequest(), personOf(t, p, kAlex), t0.Add(time.Minute))
	if !errors.Is(err, envelope.ErrMalformed) || !strings.Contains(err.Error(), "approver_key_id") {
		t.Fatalf("err = %v", err)
	}
}

func TestVerify_RefusesWrongFormat(t *testing.T) {
	p := tokenPeople(t)
	b := goodBody()
	b.Format = "fiach.approval.v2"
	raw, err := envelope.Seal(TokenDomain, kSam, b)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Verify(raw, p, goodRequest(), personOf(t, p, kAlex), t0.Add(time.Minute))
	if !errors.Is(err, envelope.ErrMalformed) || !strings.Contains(err.Error(), "format") {
		t.Fatalf("err = %v", err)
	}
}

func TestVerify_RefusesBadOperator(t *testing.T) {
	p := tokenPeople(t)
	raw := signGood(t, kSam)
	now := t0.Add(time.Minute)
	// Positive control: a real operator is accepted with the same token.
	if _, err := Verify(raw, p, goodRequest(), personOf(t, p, kAlex), now); err != nil {
		t.Fatalf("control refused: %v", err)
	}
	approverOnly := personOf(t, p, kAlex2)
	for name, op := range map[string]Person{"empty person": {}, "approver only": approverOnly, "no name": {Roles: RoleOperator}} {
		t.Run(name, func(t *testing.T) {
			if _, err := Verify(raw, p, goodRequest(), op, now); !errors.Is(err, ErrBadOperator) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestVerify_WindowEdges(t *testing.T) {
	p := tokenPeople(t)
	alex := personOf(t, p, kAlex)
	raw := signGood(t, kSam)
	if _, err := Verify(raw, p, goodRequest(), alex, t0); err != nil {
		t.Errorf("now = not_before refused: %v", err)
	}
	if _, err := Verify(raw, p, goodRequest(), alex, t0.Add(time.Hour-time.Nanosecond)); err != nil {
		t.Errorf("now just before not_after refused: %v", err)
	}
	_, err := Verify(raw, p, goodRequest(), alex, t0.Add(time.Hour))
	if !errors.Is(err, ErrOutsideWindow) || !strings.Contains(err.Error(), "not_after") {
		t.Errorf("now = not_after: err = %v", err)
	}
}

func TestVerify_RefusesBadBodyFields(t *testing.T) {
	p := tokenPeople(t)
	alex := personOf(t, p, kAlex)
	now := t0.Add(time.Minute)
	cases := []struct {
		name string
		edit func(*tokenBody)
		err  error
		text string
	}{
		{"empty ticket", func(b *tokenBody) { b.ChangeTicket = "" }, envelope.ErrMalformed, "change_ticket"},
		{"control byte ticket", func(b *tokenBody) { b.ChangeTicket = "a\nb" }, envelope.ErrMalformed, "change_ticket"},
		{"not_after equals not_before", func(b *tokenBody) { b.NotAfter = b.NotBefore }, ErrOutsideWindow, ""},
		{"not_after before not_before", func(b *tokenBody) { b.NotAfter = b.NotBefore.Add(-time.Hour) }, ErrOutsideWindow, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := goodBody()
			c.edit(&b)
			raw, err := envelope.Seal(TokenDomain, kSam, b)
			if err != nil {
				t.Fatal(err)
			}
			_, err = Verify(raw, p, goodRequest(), alex, now)
			if !errors.Is(err, c.err) || !strings.Contains(err.Error(), c.text) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func FuzzVerify(f *testing.F) {
	p := tokenPeople(f)
	alex, _ := p.Key(envelope.KeyID(pubOf(kAlex)))
	good, err := Sign(goodRequest(), "CHG-1001", kSam, t0, time.Hour)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good)
	f.Add([]byte(""))
	f.Add([]byte("{}\n"))
	now := t0.Add(time.Minute)
	f.Fuzz(func(t *testing.T, raw []byte) {
		tok, err := Verify(raw, p, goodRequest(), alex, now)
		if err != nil {
			return
		}
		_, keyID, oerr := envelope.Open(TokenDomain, raw, MaxTokenBytes, func(id string) (ed25519.PublicKey, bool) {
			person, ok := p.Key(id)
			return person.Public, ok
		})
		if oerr != nil || tok.ApproverKeyID != keyID {
			t.Fatalf("accepted token key %q, envelope key %q, err %v", tok.ApproverKeyID, keyID, oerr)
		}
	})
}

// FuzzVerifyBody signs every fuzzed body, so the fuzzer reaches the body
// parser that FuzzVerify cannot reach through the signature.
func FuzzVerifyBody(f *testing.F) {
	p := tokenPeople(f)
	alex, _ := p.Key(envelope.KeyID(pubOf(kAlex)))
	canon, err := json.Marshal(goodBody(), json.Deterministic(true))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(canon)
	f.Add([]byte("{}"))
	f.Add([]byte("null"))
	want := goodRequest()
	now := t0.Add(time.Minute)
	f.Fuzz(func(t *testing.T, body []byte) {
		tok, err := Verify(frame(body, kSam), p, want, alex, now)
		if err != nil {
			return
		}
		if field := requestDifference(want, tok.Request); field != "" || tok.ApproverKeyID != envelope.KeyID(pubOf(kSam)) {
			t.Fatalf("accepted token differs at %q: %+v", field, tok)
		}
	})
}

// TestRequestDifference_TimesByInstant pins the comparison. Two times that name
// the same instant can differ in location or in the monotonic reading, so ==
// says they differ when Equal says they match.
func TestRequestDifference_TimesByInstant(t *testing.T) {
	fixed := time.Date(2026, 12, 12, 23, 0, 0, 0, time.UTC)
	now := time.Now()
	cases := map[string]struct{ ref, same time.Time }{
		"other location":    {fixed, fixed.In(time.FixedZone("UTC+10", 10*60*60))},
		"monotonic reading": {now, now.Round(0)},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			want := goodRequest()
			want.Target.ProcessStart = c.ref
			got := want
			got.Target.ProcessStart = c.same
			if !c.same.Equal(c.ref) {
				t.Fatal("control: the two times do not name one instant")
			}
			if c.ref == c.same { //nolint:staticcheck // the control must show that == differs, so == stays
				t.Fatal("control: == does not see a difference, so the case proves nothing")
			}
			if field := requestDifference(want, got); field != "" {
				t.Errorf("same instant reported as a difference at %q", field)
			}
		})
	}
	// Positive control: a different instant is still a difference.
	other := goodRequest()
	other.Target.ProcessStart = fixed.Add(time.Nanosecond)
	base := goodRequest()
	base.Target.ProcessStart = fixed
	if field := requestDifference(base, other); field != "target.process_start" {
		t.Errorf("different instant reported as %q", field)
	}
}

// requestDifference is an independent oracle for the fuzz test. It returns the
// JSON name of the first field that differs, or "". Times compare by instant.
func requestDifference(want, got Request) string {
	checks := []struct {
		name string
		same bool
	}{
		{"request_id", want.RequestID == got.RequestID},
		{"plan_hash", want.PlanHash == got.PlanHash},
		{"action", want.Action == got.Action},
		{"asset_id", want.AssetID == got.AssetID},
		{"target.kind", want.Target.Kind == got.Target.Kind},
		{"target.pid", want.Target.PID == got.Target.PID},
		{"target.process_start", want.Target.ProcessStart.Equal(got.Target.ProcessStart)},
		{"target.file_path", want.Target.FilePath == got.Target.FilePath},
		{"target.file_sha256", want.Target.FileSHA256 == got.Target.FileSHA256},
		{"evidence_hash", want.EvidenceHash == got.EvidenceHash},
		{"policy_hash", want.PolicyHash == got.PolicyHash},
		{"people_sha256", want.PeopleSHA256 == got.PeopleSHA256},
		{"inventory_sha256", want.InventorySHA256 == got.InventorySHA256},
		{"customer_id", want.CustomerID == got.CustomerID},
		{"customer_sha256", want.CustomerSHA256 == got.CustomerSHA256},
	}
	for _, c := range checks {
		if !c.same {
			return c.name
		}
	}
	return ""
}

// verify keeps the person that the lookup returns and takes that person as
// the signer. A lookup that returns Kim's record with Sam's public key lets
// Open verify Sam's signature, but the kept person is not the signer. verify
// must check that the kept person holds the key ID that Open verified.
func TestVerify_RefusesLookupThatSwapsSigner(t *testing.T) {
	p := tokenPeople(t)
	raw := signGood(t, kSam)
	sam := personOf(t, p, kSam)
	swapped := personOf(t, p, kKim)
	swapped.Public = sam.Public

	lookup := func(string) (Person, bool) { return swapped, true }
	_, err := verify(raw, lookup, goodRequest(), personOf(t, p, kAlex), t0.Add(time.Minute))
	if !errors.Is(err, ErrSignerMismatch) {
		t.Fatalf("err = %v, want ErrSignerMismatch", err)
	}

	// Positive control: a lookup that answers the same way is accepted.
	if _, err := verify(raw, p.Key, goodRequest(), personOf(t, p, kAlex), t0.Add(time.Minute)); err != nil {
		t.Fatalf("control: %v", err)
	}
}

// Verify must refuse a validly signed `null` body with ErrMalformed. The body
// checks that stop it overlap (canonical form, format and more), so this test
// pins the outcome and not one check.
func TestVerify_RefusesSignedNullBody(t *testing.T) {
	p := tokenPeople(t)
	alex := personOf(t, p, kAlex)
	now := t0.Add(time.Minute)
	// Positive control: a good body in the same hand-built frame passes.
	canon, err := json.Marshal(goodBody(), json.Deterministic(true))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(frame(canon, kSam), p, goodRequest(), alex, now); err != nil {
		t.Fatalf("control: good body in a hand-built frame: %v", err)
	}
	_, err = Verify(frame([]byte("null"), kSam), p, goodRequest(), alex, now)
	if !errors.Is(err, envelope.ErrMalformed) {
		t.Fatalf("err = %v, want ErrMalformed", err)
	}
}

// Every leaf field of Request must change the result of requestDifference.
// A new field that the helper does not compare fails here.
func TestRequestDifference_CoversEveryField(t *testing.T) {
	var walk func(v reflect.Value, path string)
	walk = func(v reflect.Value, path string) {
		typ := v.Type()
		if typ == reflect.TypeFor[time.Time]() {
			v.Set(reflect.ValueOf(t0.Add(time.Hour)))
			return
		}
		switch typ.Kind() {
		case reflect.Struct:
			for i := range typ.NumField() {
				walk(v.Field(i), path+"."+typ.Field(i).Name)
			}
			return
		case reflect.String:
			v.SetString("changed")
		case reflect.Int64:
			v.SetInt(v.Int() + 1)
		default:
			t.Errorf("%s: kind %s is not handled by this test", path, typ.Kind())
		}
	}
	// Each leaf is changed alone, from a fixed base, so one miss shows by name.
	var leaves func(v reflect.Value, path string) []string
	leaves = func(v reflect.Value, path string) []string {
		if v.Type() == reflect.TypeFor[time.Time]() || v.Kind() != reflect.Struct {
			return []string{path}
		}
		var out []string
		for i := range v.NumField() {
			out = append(out, leaves(v.Field(i), path+"."+v.Type().Field(i).Name)...)
		}
		return out
	}
	base := goodRequest()
	paths := leaves(reflect.ValueOf(base), "Request")
	if len(paths) < 15 {
		t.Fatalf("control: found %d leaf fields, want at least 15", len(paths))
	}
	for _, path := range paths {
		got := goodRequest()
		v := reflect.ValueOf(&got).Elem()
		for _, name := range strings.Split(path, ".")[1:] {
			v = v.FieldByName(name)
		}
		walk(v, path)
		if requestDifference(base, got) == "" {
			t.Errorf("requestDifference ignores %s", path)
		}
	}
}
