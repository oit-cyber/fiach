package plan

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/oit-cyber/fiach/internal/actionlog"
	"github.com/oit-cyber/fiach/internal/approval"
	"github.com/oit-cyber/fiach/internal/asset"
	"github.com/oit-cyber/fiach/internal/detect"
	"github.com/oit-cyber/fiach/internal/envelope"
	"github.com/oit-cyber/fiach/internal/policy"
)

var now = time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)

func privKey(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
}

func pubOf(k ed25519.PrivateKey) ed25519.PublicKey { return ed25519.PublicKey(k[ed25519.SeedSize:]) }

var (
	kOp       = privKey(0x21)
	kApprover = privKey(0x22)
	kLog      = privKey(0x7f)
)

func row(name, roles string, k ed25519.PrivateKey) string {
	pub := pubOf(k)
	return fmt.Sprintf("%s,%s,%s,%s\n", envelope.KeyID(pub), name, roles, hex.EncodeToString(pub))
}

func testPeople(t testing.TB) *approval.People {
	t.Helper()
	csv := "format,fiach.people.v1\nlog_key," + hex.EncodeToString(pubOf(kLog)) + "\n" +
		"key_id,person,roles,public_key_hex\n" +
		row("Alex Operator", "operator", kOp) + row("Sam Approver", "approver", kApprover)
	p, err := approval.LoadPeople(strings.NewReader(csv))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

const inventoryCSV = `asset_id,client_id,fqdn,zone_class,critical,in_scope,host_id
WS-OFF-17,C.aabbccddeeff0011,ws-off-17.corp.example,IT,yes,yes,9e8d7c6b-5a49-4382-8170-6f5e4d3c2b1a
WS-ENG-01,C.0a1b2c3d4e5f6071,ws-eng-01.plant.example,OT,no,yes,5d0c8e3a-7f21-4b6e-9a43-1c2d3e4f5a6b
LAP-02,C.1122334455667788,lap-02.corp.example,IT,no,no,
`

func testInventory(t testing.TB) *asset.Inventory {
	t.Helper()
	inv, rej, err := asset.Load(strings.NewReader(inventoryCSV))
	if err != nil || len(rej) != 0 {
		t.Fatalf("inventory: %v %v", err, rej)
	}
	return inv
}

func hex64(c string) string { return strings.Repeat(c, 64) }

func finding(id, hostKey string) detect.Finding {
	return detect.Finding{
		ID:           id,
		HostKey:      hostKey,
		Target:       detect.Target{Kind: detect.TargetProcess, PID: 4312, ProcessStart: now.Add(-time.Hour)},
		Rules:        []string{"R"},
		Confidence:   90,
		Sources:      []detect.Source{detect.SourceVelociraptorYARA},
		EvidenceHash: hex64("e"),
		ObservedAt:   now.Add(-10 * time.Minute),
		Proposed:     detect.ActionKillProcess,
	}
}

func testInput(t testing.TB, host asset.Asset, fs ...detect.Finding) Input {
	return Input{
		Findings:        fs,
		Host:            host,
		Policy:          policy.Policy{Live: true},
		Now:             now,
		ToolVersion:     "fiach-test",
		ZipSHA256:       hex64("1"),
		CollectorSHA256: hex64("2"),
		InventorySHA256: hex64("3"),
		HostOS:          OSWindows,
		CustomerID:      "acme-water",
		CustomerSHA256:  hex64("4"),
		People:          testPeople(t),
		Rand:            rand.NewChaCha8([32]byte{1}),
	}
}

func itHost(t testing.TB) asset.Asset {
	a := testInventory(t).ByID("WS-OFF-17")
	a.HostKey = asset.CollectionHostKey(hex64("1"))
	return a
}

func otHost(t testing.TB) asset.Asset {
	a := testInventory(t).ByID("WS-ENG-01")
	a.HostKey = asset.CollectionHostKey(hex64("1"))
	return a
}

func TestBuild_ITNeedsApprovalOTRefused(t *testing.T) {
	hk := asset.CollectionHostKey(hex64("1"))

	// IT host (critical, so the verdict is the same with or without the
	// fiach_auto tag) with two findings given out of order.
	in := testInput(t, itHost(t), finding(hex64("b"), hk), finding(hex64("a"), hk))
	raw, s, err := Build(in, kOp)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Body.Items) != 2 || s.Body.Items[0].FindingID != hex64("a") || s.Body.Items[1].FindingID != hex64("b") {
		t.Fatalf("items not sorted by FindingID: %+v", s.Body.Items)
	}
	it := s.Body.Items[0]
	if it.Verdict != "needs-approval" || it.Reason != "critical-asset" || it.AssetClass != "it" ||
		it.AssetID != "WS-OFF-17" || it.Action != "kill-process" || it.HostKey != hk {
		t.Errorf("IT item = %+v", it)
	}
	if s.Operator.Name != "Alex Operator" || s.Body.OperatorKeyID != envelope.KeyID(pubOf(kOp)) {
		t.Errorf("operator = %+v", s.Operator)
	}
	got, err := Read(raw, in.People)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, s) {
		t.Errorf("Read = %+v\nBuild = %+v", got, s)
	}

	// OT host with one finding.
	rawOT, sOT, err := Build(testInput(t, otHost(t), finding(hex64("c"), hk)), kOp)
	if err != nil {
		t.Fatal(err)
	}
	ot := sOT.Body.Items[0]
	if ot.Verdict != "refuse" || ot.Reason != "ot-or-unknown-asset" || ot.AssetClass != "ot" || ot.AssetID != "WS-ENG-01" {
		t.Errorf("OT item = %+v", ot)
	}
	gotOT, err := Read(rawOT, in.People)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(gotOT, sOT) {
		t.Errorf("OT Read = %+v\nBuild = %+v", gotOT, sOT)
	}
	if s.Hash == sOT.Hash || s.Hash != envelope.Hash(Domain, mustBody(t, raw)) {
		t.Error("Hash does not bind the signed body bytes")
	}
}

func mustBody(t testing.TB, raw []byte) []byte {
	t.Helper()
	body, _, err := envelope.Open(Domain, raw, MaxPlanBytes, func(id string) (ed25519.PublicKey, bool) {
		p, ok := testPeople(t).Key(id)
		return p.Public, ok
	})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestBuild_UnverifiedHostIsRefusedAndEscaped(t *testing.T) {
	claimed := "WS\u202e1"
	hk := asset.CollectionHostKey(hex64("1"))
	host := testInventory(t).VerifyCollection(hk, claimed, asset.Observed{})
	if !host.Unverified {
		t.Fatal("setup: host should be unverified")
	}
	in := testInput(t, host, finding(hex64("a"), hk))
	raw, s, err := Build(in, kOp)
	if err != nil {
		t.Fatal(err)
	}
	it := s.Body.Items[0]
	if it.Verdict != "refuse" || it.Reason != "out-of-scope" || it.AssetClass != "ot" || it.AssetID != claimed {
		t.Errorf("item = %+v", it)
	}
	got, err := Read(raw, in.People)
	if err != nil || got.Body.Items[0].AssetID != claimed {
		t.Errorf("Read = %v %v", got.Body.Items, err)
	}
}

func TestBuild_RefusesNonOperator(t *testing.T) {
	hk := asset.CollectionHostKey(hex64("1"))
	in := testInput(t, itHost(t), finding(hex64("a"), hk))
	for name, key := range map[string]ed25519.PrivateKey{"approver": kApprover, "unknown": privKey(0x55)} {
		raw, _, err := Build(in, key)
		if err == nil || raw != nil {
			t.Errorf("%s: err=%v raw=%d bytes", name, err, len(raw))
		}
	}
	// Positive control: the operator key builds from the same input.
	if _, _, err := Build(in, kOp); err != nil {
		t.Fatalf("control: %v", err)
	}
}

// sealBody signs a hand-made body, so a test can plant a defect that Build
// would never write.
func sealBody(t testing.TB, key ed25519.PrivateKey, b Body) []byte {
	t.Helper()
	raw, err := envelope.Seal(Domain, key, b)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func goodBody(t testing.TB) Body {
	t.Helper()
	hk := asset.CollectionHostKey(hex64("1"))
	in := testInput(t, itHost(t), finding(hex64("a"), hk), finding(hex64("b"), hk))
	_, s, err := Build(in, kOp)
	if err != nil {
		t.Fatal(err)
	}
	return s.Body
}

func TestRead_Refuses(t *testing.T) {
	people := testPeople(t)
	cases := []struct {
		name string
		raw  func(Body) []byte
		want error
		rule string // text that the error must carry
	}{
		{"approver-only signer", func(b Body) []byte {
			b.OperatorKeyID = envelope.KeyID(pubOf(kApprover))
			return sealBody(t, kApprover, b)
		}, ErrNotOperator, "operator role"},
		{"operator_key_id is not the signer", func(b Body) []byte { b.OperatorKeyID = hex64("9"); return sealBody(t, kOp, b) }, envelope.ErrMalformed, "operator_key_id is not the signing key"},
		{"wrong format", func(b Body) []byte { b.Format = "fiach.plan.v2"; return sealBody(t, kOp, b) }, envelope.ErrMalformed, "format is wrong"},
		{"unknown verdict", func(b Body) []byte { b.Items[0].Verdict = "maybe"; return sealBody(t, kOp, b) }, envelope.ErrMalformed, "verdict is unknown"},
		{"bad target kind", func(b Body) []byte { b.Items[0].Target.Kind = "host"; return sealBody(t, kOp, b) }, envelope.ErrMalformed, "target kind is not process or file"},
		{"unknown action", func(b Body) []byte { b.Items[0].Action = "reboot"; return sealBody(t, kOp, b) }, envelope.ErrMalformed, "action is unknown"},
		{"OT item that needs approval", func(b Body) []byte { b.Items[0].AssetClass = "ot"; return sealBody(t, kOp, b) }, envelope.ErrMalformed, "an ot item must be refused"},
		{"request id not 32 hex", func(b Body) []byte {
			b.Items[0].RequestID = strings.ToUpper(b.Items[0].RequestID)
			return sealBody(t, kOp, b)
		}, envelope.ErrMalformed, "request_id is not 32 lowercase hex"},
		{"request id too short", func(b Body) []byte { b.Items[0].RequestID = "abcd"; return sealBody(t, kOp, b) }, envelope.ErrMalformed, "request_id is not 32 lowercase hex"},
		{"duplicate request id", func(b Body) []byte { b.Items[1].RequestID = b.Items[0].RequestID; return sealBody(t, kOp, b) }, envelope.ErrMalformed, "request_id repeats"},
		{"items not sorted", func(b Body) []byte { b.Items[0], b.Items[1] = b.Items[1], b.Items[0]; return sealBody(t, kOp, b) }, envelope.ErrMalformed, "strict order"},
		{"kill with file target", func(b Body) []byte {
			b.Items[0].Target = approval.Target{Kind: "file", FilePath: "/x", FileSHA256: hex64("a")}
			return sealBody(t, kOp, b)
		}, envelope.ErrMalformed, "kill-process needs"},
		{"kill with pid 0", func(b Body) []byte { b.Items[0].Target.PID = 0; return sealBody(t, kOp, b) }, envelope.ErrMalformed, "kill-process needs"},
		{"kill with no process start", func(b Body) []byte {
			b.Items[0].Target.ProcessStart = time.Time{}
			return sealBody(t, kOp, b)
		}, envelope.ErrMalformed, "kill-process needs"},
		{"quarantine with process target", func(b Body) []byte {
			b.Items[0].Action = "quarantine-file"
			return sealBody(t, kOp, b)
		}, envelope.ErrMalformed, "quarantine-file needs"},
		{"quarantine with empty path", func(b Body) []byte {
			b.Items[0].Action = "quarantine-file"
			b.Items[0].Target = approval.Target{Kind: "file", FileSHA256: hex64("a")}
			return sealBody(t, kOp, b)
		}, envelope.ErrMalformed, "quarantine-file needs"},
		{"quarantine with bad sha256", func(b Body) []byte {
			b.Items[0].Action = "quarantine-file"
			b.Items[0].Target = approval.Target{Kind: "file", FilePath: "/x", FileSHA256: strings.ToUpper(hex64("a"))}
			return sealBody(t, kOp, b)
		}, envelope.ErrMalformed, "quarantine-file needs"},
		{"isolate with no exact target", func(b Body) []byte {
			b.Items[0].Action = "isolate-host"
			b.Items[0].Target = approval.Target{Kind: "file", FilePath: "/x"}
			return sealBody(t, kOp, b)
		}, envelope.ErrMalformed, "isolate-host needs"},
		{"second item has another asset_id", func(b Body) []byte { b.Items[1].AssetID = "OTHER"; return sealBody(t, kOp, b) }, envelope.ErrMalformed, "differs from item 0"},
		{"second item has another host_key", func(b Body) []byte { b.Items[1].HostKey = "client:C.1"; return sealBody(t, kOp, b) }, envelope.ErrMalformed, "differs from item 0"},
		{"second item has another asset_class", func(b Body) []byte {
			b.Items[1].AssetClass = "ot"
			b.Items[1].Verdict = "refuse"
			b.Items[1].Reason = "ot-or-unknown-asset" // a reason that belongs to refuse
			b.Items[1].Concerns = nil                 // a refused item has none
			return sealBody(t, kOp, b)
		}, envelope.ErrMalformed, "differs from item 0"},
		{"over MaxItems", func(b Body) []byte {
			b.Items = nil
			for i := 0; i <= MaxItems; i++ {
				it := goodBody(t).Items[0]
				it.FindingID = fmt.Sprintf("%064x", i)
				it.RequestID = fmt.Sprintf("%032x", i)
				b.Items = append(b.Items, it)
			}
			return sealBody(t, kOp, b)
		}, envelope.ErrMalformed, "too many items"},
		{"body with extra spaces", func(b Body) []byte {
			compact, err := json.Marshal(b, json.Deterministic(true))
			if err != nil {
				t.Fatal(err)
			}
			spaced := bytes.Replace(compact, []byte(`"format":`), []byte(`"format": `), 1)
			return resign(kOp, spaced)
		}, envelope.ErrMalformed, "not in canonical form"},
		{"unknown body member", func(b Body) []byte {
			compact, err := json.Marshal(b, json.Deterministic(true))
			if err != nil {
				t.Fatal(err)
			}
			extra := append(bytes.TrimSuffix(compact, []byte("}")), []byte(`,"extra":1}`)...)
			return resign(kOp, extra)
		}, envelope.ErrMalformed, "does not decode"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Read(c.raw(goodBody(t)), people)
			if !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
			if !strings.Contains(err.Error(), c.rule) {
				t.Fatalf("err = %q, want rule text %q", err, c.rule)
			}
		})
	}

	// Positive control: the unmodified body reads, so each case above fails
	// for its own defect only.
	if _, err := Read(sealBody(t, kOp, goodBody(t)), people); err != nil {
		t.Fatalf("control: %v", err)
	}
	// Positive controls for the target rules: each exact form reads.
	for name, mut := range map[string]func(*Item){
		"quarantine": func(it *Item) {
			it.Action = "quarantine-file"
			it.Target = approval.Target{Kind: "file", FilePath: "/x", FileSHA256: hex64("a")}
			it.TargetOS = OSLinux
		},
		"isolate by file": func(it *Item) {
			it.Action = "isolate-host"
			it.Target = approval.Target{Kind: "file", FilePath: "/x", FileSHA256: hex64("a")}
		},
		"isolate by process": func(it *Item) { it.Action = "isolate-host" },
	} {
		b := goodBody(t)
		mut(&b.Items[0])
		if _, err := Read(sealBody(t, kOp, b), people); err != nil {
			t.Errorf("%s control: %v", name, err)
		}
	}
	// A body at MaxItems reads (the over-limit case differs by one item).
	b := goodBody(t)
	b.Items = nil
	for i := 0; i < MaxItems; i++ {
		it := goodBody(t).Items[0]
		it.FindingID = fmt.Sprintf("%064x", i)
		it.RequestID = fmt.Sprintf("%032x", i)
		b.Items = append(b.Items, it)
	}
	if _, err := Read(sealBody(t, kOp, b), people); err != nil {
		t.Fatalf("MaxItems control: %v", err)
	}
}

// resign signs body bytes as they are, without the canonical encoding.
func resign(key ed25519.PrivateKey, body []byte) []byte {
	sig := ed25519.Sign(key, append([]byte(Domain), body...))
	return []byte(`{"body":` + string(body) + `,"key_id":"` + envelope.KeyID(pubOf(key)) +
		`","sig":"` + base64.StdEncoding.EncodeToString(sig) + `"}` + "\n")
}

func TestRead_RefusesForeignDomainAndSize(t *testing.T) {
	people := testPeople(t)
	raw, err := envelope.Seal("fiach/approval/v1/", kOp, goodBody(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Read(raw, people); !errors.Is(err, envelope.ErrBadSignature) {
		t.Errorf("foreign domain: err = %v", err)
	}
	if _, err := Read(make([]byte, MaxPlanBytes+1), people); !errors.Is(err, envelope.ErrMalformed) {
		t.Errorf("oversize: err = %v", err)
	}
}

func TestRequest_CarriesPlanFields(t *testing.T) {
	hk := asset.CollectionHostKey(hex64("1"))
	in := testInput(t, itHost(t), finding(hex64("a"), hk))
	_, s, err := Build(in, kOp)
	if err != nil {
		t.Fatal(err)
	}
	item := s.Body.Items[0]
	gotItem, req, err := s.Request(item.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(gotItem, item) {
		t.Errorf("item = %+v", gotItem)
	}
	want := approval.Request{
		RequestID: item.RequestID, PlanHash: s.Hash, Action: "kill-process", AssetID: "WS-OFF-17",
		Target: item.Target, EvidenceHash: hex64("e"), PolicyHash: in.Policy.Hash(),
		PeopleSHA256: in.People.SHA256(), InventorySHA256: hex64("3"),
		CustomerID: "acme-water", CustomerSHA256: hex64("4"),
	}
	if req != want {
		t.Errorf("req = %+v\nwant %+v", req, want)
	}
	if _, _, err := s.Request(strings.Repeat("0", 32)); err == nil {
		t.Error("unknown request ID accepted")
	}
}

func TestCheckAsset(t *testing.T) {
	inv := testInventory(t)
	ok := func(id string) error {
		return CheckAsset(Item{AssetID: id, AssetClass: "it", Verdict: "needs-approval"}, inv)
	}
	if err := ok("WS-OFF-17"); err != nil {
		t.Fatalf("IT in scope: %v", err)
	}
	for name, id := range map[string]string{"OT": "WS-ENG-01", "unknown": "NOPE", "out of scope": "LAP-02"} {
		if err := ok(id); err == nil {
			t.Errorf("%s asset passed", name)
		}
	}
	if err := CheckAsset(Item{AssetID: "WS-OFF-17", AssetClass: "it", Verdict: "needs-approval"}, nil); err == nil {
		t.Error("nil inventory passed")
	}
}

func TestActionName(t *testing.T) {
	for k, want := range map[detect.ActionKind]string{
		detect.ActionKillProcess:    "kill-process",
		detect.ActionQuarantineFile: "quarantine-file",
		detect.ActionIsolateHost:    "isolate-host",
		detect.ActionNone:           "",
	} {
		if got := ActionName(k); got != want {
			t.Errorf("ActionName(%d) = %q, want %q", k, got, want)
		}
	}
}

func TestLogProposals_OnePerItem(t *testing.T) {
	hk := asset.CollectionHostKey(hex64("1"))
	_, s, err := Build(testInput(t, itHost(t), finding(hex64("a"), hk), finding(hex64("b"), hk)), kOp)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "log")
	l, err := actionlog.Open(path, kLog)
	if err != nil {
		t.Fatal(err)
	}
	if err := LogProposals(l, s, now); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path) //nolint:gosec // a test path under t.TempDir
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.Close(); err != nil {
			t.Error(err)
		}
	})
	var got []Proposal
	_, err = actionlog.Verify(f, pubOf(kLog), actionlog.VerifyOptions{Visit: func(e actionlog.Entry) error {
		if e.Kind != actionlog.KindProposal {
			t.Errorf("kind = %q", e.Kind)
		}
		var p Proposal
		if err := json.Unmarshal(e.Payload, &p, json.RejectUnknownMembers(true)); err != nil {
			return err
		}
		got = append(got, p)
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("entries = %d", len(got))
	}
	for i, it := range s.Body.Items {
		want := Proposal{RequestID: it.RequestID, PlanHash: s.Hash, FindingID: it.FindingID, Verdict: it.Verdict, Reason: it.Reason, Action: it.Action}
		if got[i] != want {
			t.Errorf("entry %d = %+v, want %+v", i, got[i], want)
		}
	}
}

func FuzzRead(f *testing.F) {
	people := testPeople(f)
	hk := asset.CollectionHostKey(hex64("1"))
	raw, _, err := Build(testInput(f, itHost(f), finding(hex64("a"), hk), finding(hex64("b"), hk)), kOp)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(raw)
	qin := testInput(f, itHost(f), quarantineFinding(hex64("a"), hk))
	qin.HostOS = OSLinux
	qraw, _, err := Build(qin, kOp)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(qraw)
	f.Add(sealBody(f, kOp, pathOmittedBody(f)))
	f.Add([]byte{})
	f.Add([]byte("{}\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		s, err := Read(data, people)
		if err != nil {
			return
		}
		if len(s.Body.Items) > MaxItems {
			t.Fatalf("accepted %d items", len(s.Body.Items))
		}
		seen := map[string]bool{}
		for _, it := range s.Body.Items {
			if seen[it.RequestID] {
				t.Fatal("accepted a duplicate request ID")
			}
			seen[it.RequestID] = true
			if it.PathOmitted && (it.Target.Kind != "file" || it.Target.FilePath != "") {
				t.Fatal("accepted a path_omitted item with a path or a non-file target")
			}
			if it.Verdict == policy.NeedsApproval.String() && it.Action == ActionQuarantine {
				if _, ok := QuarantineDest(it.TargetOS, it.Target.FileSHA256); !ok {
					t.Fatal("accepted a needs-approval quarantine item with no destination")
				}
			}
		}
	})
}

func TestRead_RefusesBadCustomerFields(t *testing.T) {
	people := testPeople(t)
	// Positive control: the unchanged body is accepted, so a refusal below
	// comes from the edited field.
	if _, err := Read(sealBody(t, kOp, goodBody(t)), people); err != nil {
		t.Fatalf("control: %v", err)
	}
	cases := []struct {
		name string
		edit func(*Body)
		rule string
	}{
		{"empty customer_id", func(b *Body) { b.CustomerID = "" }, "customer_id"},
		{"upper-case customer_id", func(b *Body) { b.CustomerID = "Acme" }, "customer_id"},
		{"customer_id with a space", func(b *Body) { b.CustomerID = "acme water" }, "customer_id"},
		{"customer_id with a right-to-left mark", func(b *Body) { b.CustomerID = "acme\u202e" }, "customer_id"},
		{"customer_id over 64 bytes", func(b *Body) { b.CustomerID = strings.Repeat("a", 65) }, "customer_id"},
		{"empty customer_sha256", func(b *Body) { b.CustomerSHA256 = "" }, "hash field"},
		{"upper-case customer_sha256", func(b *Body) { b.CustomerSHA256 = strings.ToUpper(hex64("a")) }, "hash field"},
		{"short customer_sha256", func(b *Body) { b.CustomerSHA256 = "abcd" }, "hash field"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := goodBody(t)
			c.edit(&b)
			_, err := Read(sealBody(t, kOp, b), people)
			if !errors.Is(err, envelope.ErrMalformed) || !strings.Contains(err.Error(), c.rule) {
				t.Fatalf("err = %v", err)
			}
			if strings.ContainsAny(err.Error(), "\u202e") {
				t.Fatalf("error carries input bytes: %q", err)
			}
		})
	}
}

func TestRead_AcceptsPeopleHashOfAnotherList(t *testing.T) {
	// The people list may change after a plan is written, so Read checks the
	// form of people_sha256 only. The token binds the hash.
	b := goodBody(t)
	b.PeopleSHA256 = hex64("9")
	if _, err := Read(sealBody(t, kOp, b), testPeople(t)); err != nil {
		t.Fatal(err)
	}
	b.PeopleSHA256 = "xyz"
	_, err := Read(sealBody(t, kOp, b), testPeople(t))
	if err == nil || !strings.Contains(err.Error(), "hash field") {
		t.Fatalf("bad form: err = %v", err)
	}
}

func TestBuild_RefusesDuplicateFindingID(t *testing.T) {
	hk := asset.CollectionHostKey(hex64("1"))
	in := testInput(t, itHost(t), finding(hex64("a"), hk), finding(hex64("a"), hk))
	raw, _, err := Build(in, kOp)
	if err == nil || raw != nil || !strings.Contains(err.Error(), "finding ID") {
		t.Fatalf("err = %v, raw = %d bytes", err, len(raw))
	}
}

func TestCheckAsset_RefusesItemThatPlanRefused(t *testing.T) {
	inv := testInventory(t)
	hk := asset.CollectionHostKey(hex64("1"))

	// An unverified host that claims a real IT asset ID.
	host := inv.VerifyCollection(hk, "WS-OFF-17", asset.Observed{Hostname: "other"})
	if !host.Unverified {
		t.Fatal("setup: host should be unverified")
	}
	_, s, err := Build(testInput(t, host, finding(hex64("a"), hk)), kOp)
	if err != nil {
		t.Fatal(err)
	}
	it := s.Body.Items[0]
	if it.AssetID != "WS-OFF-17" || it.AssetClass != "ot" || it.Verdict != "refuse" {
		t.Fatalf("setup: item = %+v", it)
	}
	if err := CheckAsset(it, inv); err == nil {
		t.Error("an item that the plan refused passed CheckAsset")
	}

	// Positive control: the same item from a verified host passes.
	seen := asset.Observed{Hostname: "ws-off-17", Fqdn: "ws-off-17.corp.example", HostID: "9e8d7c6b-5a49-4382-8170-6f5e4d3c2b1a"}
	verified := inv.VerifyCollection(hk, "WS-OFF-17", seen)
	if !verified.Verified {
		t.Fatal("setup: host should be verified")
	}
	_, s, err = Build(testInput(t, verified, finding(hex64("a"), hk)), kOp)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckAsset(s.Body.Items[0], inv); err != nil {
		t.Errorf("verified IT item: %v", err)
	}
}

func TestBuild_KeepsRefusedItemWithInexactTarget(t *testing.T) {
	hk := asset.CollectionHostKey(hex64("1"))
	bad := finding(hex64("b"), hk)
	bad.Target.PID = 0
	in := testInput(t, itHost(t), finding(hex64("a"), hk), bad)
	raw, s, err := Build(in, kOp)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.Body.Items[0]; got.Verdict != "needs-approval" {
		t.Errorf("exact item = %+v", got)
	}
	if got := s.Body.Items[1]; got.Verdict != "refuse" || got.Reason != "target-not-exact" {
		t.Errorf("inexact item = %+v", got)
	}
	back, err := Read(raw, in.People)
	if err != nil || !reflect.DeepEqual(back, s) {
		t.Errorf("Read = %v, equal = %v", err, reflect.DeepEqual(back, s))
	}

	// A refused item still needs well-formed strings.
	b := s.Body
	b.Items = slices.Clone(b.Items)
	b.Items[1].Target.FileSHA256 = "not-hex"
	if _, err := Read(sealBody(t, kOp, b), in.People); err == nil || !strings.Contains(err.Error(), "file_sha256") {
		t.Errorf("bad sha256 on a refused item: err = %v", err)
	}
}

// The IT test host is critical and the test policy sets no evidence age, so
// a needs-approval item carries critical-asset and stale-evidence.
func TestBuild_FillsConcernsForNeedsApprovalOnly(t *testing.T) {
	hk := asset.CollectionHostKey(hex64("1"))
	_, s, err := Build(testInput(t, itHost(t), finding(hex64("a"), hk)), kOp)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := s.Body.Items[0].Concerns, []string{"critical-asset", "stale-evidence"}; !slices.Equal(got, want) {
		t.Errorf("Concerns = %v, want %v", got, want)
	}

	// An OT item is refused and carries no concerns, though the finding is
	// stale (a positive control: the same finding on an IT host has them).
	_, sOT, err := Build(testInput(t, otHost(t), finding(hex64("c"), hk)), kOp)
	if err != nil {
		t.Fatal(err)
	}
	if got := sOT.Body.Items[0].Concerns; got != nil {
		t.Errorf("OT item Concerns = %v, want nil", got)
	}

	// A clean needs-approval item has none, and Read keeps nil.
	in := testInput(t, itHost(t), finding(hex64("d"), hk))
	in.Host.Critical = false
	in.Policy.MaxEvidenceAge = time.Hour
	in.Policy.MinConfidence = map[detect.ActionKind]int{detect.ActionKillProcess: 50}
	in.Policy.WindowLimit = 0
	_, sClean, err := Build(in, kOp)
	if err != nil {
		t.Fatal(err)
	}
	if it := sClean.Body.Items[0]; it.Verdict != "needs-approval" || it.Concerns != nil {
		t.Errorf("clean item = %+v", it)
	}
}

func TestRead_RefusesBadConcerns(t *testing.T) {
	people := testPeople(t)
	cases := []struct {
		name     string
		concerns []string
		verdict  string // "" keeps needs-approval
		rule     string
	}{
		{"unknown concern", []string{"window-limit"}, "", "concerns"},
		{"hostile concern", []string{"critical-asset\u202e"}, "", "concerns"},
		{"duplicate", []string{"critical-asset", "critical-asset"}, "", "concerns"},
		{"out of check order", []string{"stale-evidence", "critical-asset"}, "", "concerns"},
		{"on a refused item", []string{"critical-asset"}, "refuse", "concerns"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := goodBody(t)
			b.Items[0].Concerns = c.concerns
			if c.verdict != "" {
				b.Items[0].Verdict = c.verdict
				b.Items[0].Reason = "target-not-exact" // a reason that belongs to refuse
			}
			_, err := Read(sealBody(t, kOp, b), people)
			if !errors.Is(err, envelope.ErrMalformed) || !strings.Contains(err.Error(), c.rule) {
				t.Fatalf("err = %v, want ErrMalformed with %q", err, c.rule)
			}
			if strings.ContainsRune(err.Error(), '\u202e') {
				t.Errorf("error carries input bytes: %q", err)
			}
		})
	}

	// An empty list written out is not the canonical form (omitempty drops
	// it). The envelope layer refuses it before checkBody runs.
	compact, err := json.Marshal(goodBody(t), json.Deterministic(true))
	if err != nil {
		t.Fatal(err)
	}
	spelled := bytes.Replace(compact, []byte(`"reason":"critical-asset",`), []byte(`"reason":"critical-asset","concerns":[],`), 1)
	if bytes.Equal(spelled, compact) {
		t.Fatal("instrument: the empty list was not inserted")
	}
	if _, err := Read(resign(kOp, spelled), people); !errors.Is(err, envelope.ErrMalformed) {
		t.Errorf("empty concerns list: err = %v", err)
	}

	// Positive controls: every valid list reads, so the cases above fail for
	// their own defect only.
	all := []string{"critical-asset", "low-confidence", "isolate-needs-two-sources", "evidence-in-future", "stale-evidence"}
	for _, ok := range [][]string{nil, {"critical-asset"}, {"stale-evidence"}, all} {
		b := goodBody(t)
		b.Items[0].Concerns = ok
		if _, err := Read(sealBody(t, kOp, b), people); err != nil {
			t.Errorf("control %v: %v", ok, err)
		}
	}
}

// reasonItem is a valid item with the given verdict and reason. A needs-approval
// item with a refusal reason or a refused item with a reason of another
// verdict is the defect that the tests plant.
func reasonItem(t testing.TB, verdict policy.Verdict, reason policy.Reason) Body {
	t.Helper()
	b := goodBody(t)
	b.Items[0].Verdict = verdict.String()
	b.Items[0].Reason = string(reason)
	b.Items[0].Concerns = nil
	return b
}

func TestRead_VerdictReasonPairs(t *testing.T) {
	people := testPeople(t)
	const rule = "reason does not match verdict"
	reasons := []policy.Reason{
		policy.ReasonStopSwitch, policy.ReasonAssetMismatch, policy.ReasonOutOfScope, policy.ReasonOTOrUnknown,
		policy.ReasonTargetNotExact, policy.ReasonCriticalAsset, policy.ReasonLowConfidence, policy.ReasonSingleSource,
		policy.ReasonEvidenceInFuture, policy.ReasonStaleEvidence, policy.ReasonWindowLimit, policy.ReasonAutoNotBuilt,
		policy.ReasonAllChecksPassed,
	}
	verdicts := []policy.Verdict{policy.Refuse, policy.NeedsApproval, policy.Auto}
	// Every pair: it reads exactly when VerdictFor says the reason belongs to the verdict.
	for _, r := range reasons {
		for _, v := range verdicts {
			want, _ := policy.VerdictFor(r)
			_, err := Read(sealBody(t, kOp, reasonItem(t, v, r)), people)
			switch {
			case v == want && err != nil:
				t.Errorf("%s/%s: control fails: %v", v, r, err)
			case v != want && (!errors.Is(err, envelope.ErrMalformed) || !strings.Contains(err.Error(), rule)):
				t.Errorf("%s/%s: err = %v, want ErrMalformed with %q", v, r, err, rule)
			}
		}
	}
	// Named cases from the issue.
	for name, c := range map[string]struct {
		v policy.Verdict
		r policy.Reason
	}{
		"refuse with all-checks-passed":     {policy.Refuse, policy.ReasonAllChecksPassed},
		"needs-approval with ot-or-unknown": {policy.NeedsApproval, policy.ReasonOTOrUnknown},
		"unknown reason":                    {policy.Refuse, "no-such-reason"},
	} {
		_, err := Read(sealBody(t, kOp, reasonItem(t, c.v, c.r)), people)
		if err == nil || !strings.Contains(err.Error(), rule) || !errors.Is(err, envelope.ErrMalformed) {
			t.Errorf("%s: err = %v, want ErrMalformed with %q", name, err, rule)
		}
	}
}

func TestRead_FilePathLimit(t *testing.T) {
	people := testPeople(t)
	refusedFile := func(n int) Body {
		b := reasonItem(t, policy.Refuse, policy.ReasonTargetNotExact)
		b.Items[0].Target = approval.Target{Kind: "file", FilePath: strings.Repeat("a", n), FileSHA256: hex64("a")}
		return b
	}
	if _, err := Read(sealBody(t, kOp, refusedFile(MaxFilePathBytes)), people); err != nil {
		t.Fatalf("control at the limit: %v", err)
	}
	_, err := Read(sealBody(t, kOp, refusedFile(MaxFilePathBytes+1)), people)
	if !errors.Is(err, envelope.ErrMalformed) || !strings.Contains(err.Error(), "file_path is too long") {
		t.Fatalf("over the limit: err = %v", err)
	}
	if strings.Contains(err.Error(), "aaaa") {
		t.Errorf("error carries input bytes: %q", err)
	}
}

func TestBuild_EveryPathLongStillFits(t *testing.T) {
	hk := asset.CollectionHostKey(hex64("1"))
	// The worst case: MaxItems findings, each with the longest real path.
	// Before issue #11, eleven such paths refused the whole plan.
	fs := make([]detect.Finding, MaxItems)
	for i := range fs {
		fs[i] = longFile(i+1, hk, detect.ActionQuarantineFile)
	}
	raw, s, err := Build(testInput(t, itHost(t), fs...), kOp)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if len(raw) > MaxPlanBytes || len(s.Body.Items) != MaxItems {
		t.Fatalf("plan is %d bytes with %d items", len(raw), len(s.Body.Items))
	}
	if n := len(omitted(s)); n < MaxItems-10 {
		t.Errorf("%d paths omitted, want at least %d", n, MaxItems-10)
	}
}

func TestRead_TooLargeIsNamed(t *testing.T) {
	// Read names the same sentinel and still matches ErrMalformed.
	if _, err := Read(make([]byte, MaxPlanBytes+1), testPeople(t)); !errors.Is(err, ErrTooLarge) || !errors.Is(err, envelope.ErrMalformed) {
		t.Errorf("Read oversize: err = %v", err)
	}
}

func TestBuild_Edges(t *testing.T) {
	hk := asset.CollectionHostKey(hex64("1"))
	t.Run("MaxItems+1 findings", func(t *testing.T) {
		mk := func(n int) Input {
			fs := make([]detect.Finding, n)
			for i := range fs {
				fs[i] = finding(fmt.Sprintf("%064x", i+1), hk)
			}
			return testInput(t, itHost(t), fs...)
		}
		if _, _, err := Build(mk(MaxItems+1), kOp); err == nil || !strings.Contains(err.Error(), "more than") {
			t.Fatalf("err = %v", err)
		}
		if _, _, err := Build(mk(MaxItems), kOp); err != nil {
			t.Fatalf("control at MaxItems: %v", err)
		}
	})
	t.Run("zero findings", func(t *testing.T) {
		_, s, err := Build(testInput(t, itHost(t)), kOp)
		if err != nil || len(s.Body.Items) != 0 {
			t.Fatalf("items = %d, err = %v", len(s.Body.Items), err)
		}
	})
	t.Run("nil Rand uses crypto/rand", func(t *testing.T) {
		in := testInput(t, itHost(t), finding(hex64("a"), hk))
		in.Rand = nil
		_, a, err := Build(in, kOp)
		if err != nil {
			t.Fatal(err)
		}
		_, b, err := Build(in, kOp)
		if err != nil {
			t.Fatal(err)
		}
		if a.Body.PlanID == b.Body.PlanID {
			t.Errorf("two builds gave the same plan ID")
		}
		// Control: a fixed seed gives the same ID twice, so the test can see a repeat.
		in.Rand = rand.NewChaCha8([32]byte{1})
		_, c, errC := Build(in, kOp)
		in.Rand = rand.NewChaCha8([32]byte{1})
		_, d, errD := Build(in, kOp)
		if errC != nil || errD != nil {
			t.Fatalf("control builds: %v, %v", errC, errD)
		}
		if c.Body.PlanID != d.Body.PlanID {
			t.Errorf("control: a fixed seed gave two IDs")
		}
	})
	t.Run("63-byte key", func(t *testing.T) {
		in := testInput(t, itHost(t), finding(hex64("a"), hk))
		// The length rule must be the one that fires: a short key would
		// otherwise fail later as an unknown operator.
		if _, _, err := Build(in, kOp[:ed25519.PrivateKeySize-1]); err == nil || !strings.Contains(err.Error(), "wrong length") {
			t.Fatalf("63-byte key: err = %v", err)
		}
		if _, _, err := Build(in, kOp); err != nil {
			t.Fatalf("control: %v", err)
		}
	})
}

func TestRead_FieldRules(t *testing.T) {
	people := testPeople(t)
	cases := []struct {
		name string
		mut  func(*Body)
		rule string
	}{
		{"bad asset_class", func(b *Body) { b.Items[0].AssetClass = "xx" }, "asset_class is not it or ot"},
		{"bad reason", func(b *Body) { b.Items[0].Reason = "Critical Asset" }, "reason is not"},
		{"bad evidence_hash", func(b *Body) { b.Items[0].EvidenceHash = hex64("E") }, "evidence_hash is not"},
		{"bad file_sha256", func(b *Body) {
			// A refused item skips the exact-target rule, so only this rule can fire.
			b.Items[0].Verdict, b.Items[0].Reason, b.Items[0].Concerns = "refuse", "target-not-exact", nil
			b.Items[0].Target = approval.Target{Kind: "file", FilePath: "/x", FileSHA256: hex64("A")}
		}, "file_sha256 is not"},
		{"zero observed_at", func(b *Body) { b.Items[0].ObservedAt = time.Time{} }, "observed_at is missing"},
		{"zero created_at", func(b *Body) { b.CreatedAt = time.Time{} }, "created_at is missing"},
		{"oversize tool_version", func(b *Body) { b.ToolVersion = strings.Repeat("v", MaxToolVersion+1) }, "tool_version is not"},
	}
	// Control: the unmodified body reads, and tool_version at the limit reads.
	if _, err := Read(sealBody(t, kOp, goodBody(t)), people); err != nil {
		t.Fatalf("control: %v", err)
	}
	b := goodBody(t)
	b.ToolVersion = strings.Repeat("v", MaxToolVersion)
	if _, err := Read(sealBody(t, kOp, b), people); err != nil {
		t.Fatalf("tool_version at the limit: %v", err)
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := goodBody(t)
			c.mut(&b)
			_, err := Read(sealBody(t, kOp, b), people)
			if !errors.Is(err, envelope.ErrMalformed) || !strings.Contains(err.Error(), c.rule) {
				t.Fatalf("err = %v, want ErrMalformed with %q", err, c.rule)
			}
		})
	}
}

func TestKnownAction(t *testing.T) {
	for _, a := range []string{ActionKill, ActionQuarantine, ActionIsolate} {
		if !KnownAction(a) {
			t.Errorf("KnownAction(%q) = false", a)
		}
	}
	for _, a := range []string{"", "Kill-process", "kill-process ", "reboot"} {
		if KnownAction(a) {
			t.Errorf("KnownAction(%q) = true", a)
		}
	}
}

// Read must refuse a validly signed `null` body with ErrMalformed. The body
// checks that stop it overlap (canonical form and format), so this test pins
// the outcome and not one check.
func TestRead_RefusesSignedNullBody(t *testing.T) {
	people := testPeople(t)
	// Positive control: the same hand-built frame holds a good body and passes.
	good, err := json.Marshal(goodBody(t), json.Deterministic(true))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Read(resign(kOp, good), people); err != nil {
		t.Fatalf("control: good body in a hand-built frame: %v", err)
	}
	_, err = Read(resign(kOp, []byte("null")), people)
	if !errors.Is(err, envelope.ErrMalformed) {
		t.Fatalf("err = %v, want ErrMalformed", err)
	}
}
