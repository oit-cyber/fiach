package respond

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/oit-cyber/fiach/internal/actionlog"
	"github.com/oit-cyber/fiach/internal/approval"
	"github.com/oit-cyber/fiach/internal/asset"
	"github.com/oit-cyber/fiach/internal/detect"
	"github.com/oit-cyber/fiach/internal/envelope"
	"github.com/oit-cyber/fiach/internal/plan"
	"github.com/oit-cyber/fiach/internal/policy"
	"github.com/oit-cyber/fiach/internal/trust"
)

var now = time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)

func fixedClock(t time.Time) func() time.Time { return func() time.Time { return t } }

func privKey(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
}

func pubOf(k ed25519.PrivateKey) ed25519.PublicKey { return ed25519.PublicKey(k[ed25519.SeedSize:]) }

var (
	kOp  = privKey(0x21)
	kSam = privKey(0x22)
	kLog = privKey(0x7f)
)

func row(name, roles string, k ed25519.PrivateKey) string {
	pub := pubOf(k)
	return fmt.Sprintf("%s,%s,%s,%s\n", envelope.KeyID(pub), name, roles, hex.EncodeToString(pub))
}

const peopleHead = "format,fiach.people.v1\nlog_key,"

func peopleCSV(extra string) string {
	return peopleHead + hex.EncodeToString(pubOf(kLog)) + "\nkey_id,person,roles,public_key_hex\n" +
		row("Alex Operator", "operator", kOp) + row("Sam Approver", "approver", kSam) + extra
}

func loadPeople(t testing.TB, csv string) *approval.People {
	t.Helper()
	p, err := approval.LoadPeople(strings.NewReader(csv))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

const inventoryCSV = `asset_id,client_id,fqdn,zone_class,critical,in_scope,host_id
WS-OFF-17,C.aabbccddeeff0011,ws-off-17.corp.example,IT,yes,yes,9e8d7c6b-5a49-4382-8170-6f5e4d3c2b1a
WS-ENG-01,C.0a1b2c3d4e5f6071,ws-eng-01.plant.example,OT,no,yes,5d0c8e3a-7f21-4b6e-9a43-1c2d3e4f5a6b
`

func hex64(c string) string { return strings.Repeat(c, 64) }

// counting wraps a sink and counts the calls that reach it.
type counting struct {
	inner Sink
	calls int
}

func (c *counting) Send(ctx context.Context, a Action) (Outcome, error) {
	c.calls++
	return c.inner.Send(ctx, a)
}

func (c *counting) DryRun() bool { return true }

type failing struct{}

func (failing) Send(context.Context, Action) (Outcome, error) {
	return Outcome{}, errors.New("sink says /secret/\u202epath")
}

type fixture struct {
	cfg    Config
	sink   *counting
	item   plan.Item
	signed plan.Signed
	req    approval.Request
}

// openLog opens the log of cfg. A log that does not exist yet starts with a
// valid init entry for the customer, as `fiach log init` writes it.
func openLog(t *testing.T, cfg Config) *actionlog.Log {
	t.Helper()
	_, statErr := os.Stat(cfg.LogPath)
	l, err := actionlog.Open(cfg.LogPath, kLog)
	if err != nil {
		t.Fatal(err)
	}
	if errors.Is(statErr, os.ErrNotExist) {
		appendInit(t, l, cfg.CustomerID)
	}
	return l
}

func appendInit(t *testing.T, l *actionlog.Log, customerID string) {
	t.Helper()
	if _, err := l.Append(actionlog.KindInit, now, trust.LogInit{CustomerID: customerID, PeopleSHA256: hex64("5")}); err != nil {
		t.Fatal(err)
	}
}

// newFixture builds people, inventory, a plan with one item, the proposals
// in a temp log and a token from Sam.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	people := loadPeople(t, peopleCSV(""))
	inv, rej, err := asset.Load(strings.NewReader(inventoryCSV))
	if err != nil || len(rej) != 0 {
		t.Fatalf("inventory: %v %v", err, rej)
	}
	host := inv.ByID("WS-OFF-17")
	host.HostKey = asset.CollectionHostKey(hex64("1"))
	f := detect.Finding{
		ID: hex64("a"), HostKey: host.HostKey,
		Target:       detect.Target{Kind: detect.TargetProcess, PID: 4312, ProcessStart: now.Add(-time.Hour)},
		Rules:        []string{"R"},
		Confidence:   90,
		Sources:      []detect.Source{detect.SourceVelociraptorYARA},
		EvidenceHash: hex64("e"), ObservedAt: now.Add(-10 * time.Minute),
		Proposed: detect.ActionKillProcess,
	}
	raw, signed, err := plan.Build(plan.Input{
		Findings: []detect.Finding{f}, Host: host, Policy: policy.Policy{Live: true}, Now: now,
		ToolVersion: "fiach-test", ZipSHA256: hex64("1"), CollectorSHA256: hex64("2"),
		InventorySHA256: inv.SHA256(), CustomerID: "acme-water", CustomerSHA256: hex64("6"),
		People: people, Rand: rand.NewChaCha8([32]byte{1}),
	}, kOp)
	if err != nil {
		t.Fatal(err)
	}
	return finish(t, people, inv, raw, signed, true)
}

// finish logs the proposals when withProposals is set, signs a token and
// fills the Config.
func finish(t *testing.T, people *approval.People, inv *asset.Inventory, raw []byte, signed plan.Signed, withProposals bool) *fixture {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "action.log")
	if withProposals {
		l, err := actionlog.Open(logPath, kLog)
		if err != nil {
			t.Fatal(err)
		}
		appendInit(t, l, signed.Body.CustomerID)
		if err := plan.LogProposals(l, signed, now); err != nil {
			t.Fatal(err)
		}
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
	}

	it := signed.Body.Items[0]
	_, req, err := signed.Request(it.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := approval.Sign(req, "CHG-1001", kSam, now.Add(-time.Minute), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	sink := &counting{inner: DryRunSink{}}
	fx := &fixture{
		cfg: Config{
			Plan: raw, Token: tok, People: people, Inventory: inv,
			CustomerID: signed.Body.CustomerID, CustomerSHA256: signed.Body.CustomerSHA256,
			// With no log, any well-formed head: the missing log is refused first.
			LogPath: logPath, Checkpoint: actionlog.Head{Seq: 1, Hash: hex64("0")}, LogKey: kLog, Sink: sink, Now: fixedClock(now),
		},
		sink: sink, item: it, signed: signed, req: req,
	}
	if withProposals {
		pinHead(t, &fx.cfg) // the head that the change ticket holds after plan
	}
	return fx
}

// pinHead sets the checkpoint to the head of the log as it is now, as the
// change ticket would hold it. Tests that write their own log call it.
func pinHead(t *testing.T, cfg *Config) {
	t.Helper()
	es := readLog(t, cfg.LogPath)
	last := es[len(es)-1]
	cfg.Checkpoint = actionlog.Head{Seq: last.Seq, Hash: last.Hash}
}

func readLog(t *testing.T, path string) []actionlog.Entry {
	t.Helper()
	f, err := os.Open(path) //nolint:gosec // a test temp path
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // read-only
	var es []actionlog.Entry
	if _, err := actionlog.Verify(f, pubOf(kLog), actionlog.VerifyOptions{Visit: func(e actionlog.Entry) error {
		es = append(es, e)
		return nil
	}}); err != nil {
		t.Fatal(err)
	}
	return es
}

func kinds(es []actionlog.Entry) []actionlog.Kind {
	var ks []actionlog.Kind
	for _, e := range es {
		ks = append(ks, e.Kind)
	}
	return ks
}

func TestExecute_DryRunWritesIntentThenResult(t *testing.T) {
	fx := newFixture(t)
	out, err := Execute(context.Background(), fx.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if out.Sent {
		t.Error("dry run reports Sent")
	}
	if want := plan.Render(fx.item); !reflect.DeepEqual(out.Lines, want) {
		t.Errorf("Lines = %q, want %q", out.Lines, want)
	}
	if fx.sink.calls != 1 {
		t.Errorf("sink calls = %d, want 1", fx.sink.calls)
	}
	es := readLog(t, fx.cfg.LogPath)
	if want := []actionlog.Kind{actionlog.KindInit, actionlog.KindProposal, actionlog.KindIntent, actionlog.KindResult}; !reflect.DeepEqual(kinds(es), want) {
		t.Fatalf("log kinds = %v, want %v", kinds(es), want)
	}
	var in Intent
	if err := json.Unmarshal(es[2].Payload, &in); err != nil {
		t.Fatal(err)
	}
	tok, err := approval.Verify(fx.cfg.Token, fx.cfg.People, fx.req, fx.signed.Operator, now)
	if err != nil {
		t.Fatal(err)
	}
	wantIn := Intent{
		RequestID: fx.item.RequestID, PlanHash: fx.signed.Hash, TokenSHA256: tok.SHA256,
		ApproverKeyID: envelope.KeyID(pubOf(kSam)), ChangeTicket: "CHG-1001", DryRun: true,
	}
	if in != wantIn {
		t.Errorf("intent = %+v, want %+v", in, wantIn)
	}
	var res Result
	if err := json.Unmarshal(es[3].Payload, &res); err != nil {
		t.Fatal(err)
	}
	if res != (Result{RequestID: fx.item.RequestID, Delivery: DeliveryNotSent}) {
		t.Errorf("result = %+v", res)
	}
}

func TestExecute_ReplayRefused(t *testing.T) {
	fx := newFixture(t)
	if _, err := Execute(context.Background(), fx.cfg); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(fx.cfg.LogPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Execute(context.Background(), fx.cfg); !errors.Is(err, ErrAlreadyUsed) {
		t.Fatalf("err = %v, want ErrAlreadyUsed", err)
	}
	if fx.sink.calls != 1 {
		t.Errorf("sink calls = %d, want 1", fx.sink.calls)
	}
	after, err := os.ReadFile(fx.cfg.LogPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Error("log changed on replay")
	}
}

func TestExecute_NoProposalRefused(t *testing.T) {
	fx := newFixture(t)
	other := finish(t, fx.cfg.People, fx.cfg.Inventory, fx.cfg.Plan, fx.signed, false)
	if _, err := Execute(context.Background(), other.cfg); !errors.Is(err, ErrNoLogInit) {
		t.Fatalf("missing log: err = %v, want ErrNoLogInit", err)
	}
	// Positive control: a log that holds a proposal for another request is also refused.
	l := openLog(t, other.cfg)
	if _, err := l.Append(actionlog.KindProposal, now, map[string]string{"request_id": hex64("9")[:32]}); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	pinHead(t, &other.cfg)
	if _, err := Execute(context.Background(), other.cfg); !errors.Is(err, ErrNoProposal) {
		t.Fatalf("other proposal: err = %v, want ErrNoProposal", err)
	}
	if other.sink.calls != 0 {
		t.Errorf("sink calls = %d, want 0", other.sink.calls)
	}
}

func TestExecute_PeopleListChanged(t *testing.T) {
	fx := newFixture(t)
	fx.cfg.People = loadPeople(t, peopleCSV(row("Jo Extra", "approver", privKey(0x23))))
	_, err := Execute(context.Background(), fx.cfg)
	if !errors.Is(err, ErrHashMismatch) || !strings.Contains(err.Error(), "people_sha256") {
		t.Fatalf("err = %v, want ErrHashMismatch naming people_sha256", err)
	}
	if fx.sink.calls != 0 {
		t.Errorf("sink calls = %d, want 0", fx.sink.calls)
	}
}

func TestExecute_InventoryHashChanged(t *testing.T) {
	fx := newFixture(t)
	inv, _, err := asset.Load(strings.NewReader(inventoryCSV + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	fx.cfg.Inventory = inv
	_, err = Execute(context.Background(), fx.cfg)
	if !errors.Is(err, ErrHashMismatch) || !strings.Contains(err.Error(), "inventory_sha256") {
		t.Fatalf("err = %v, want ErrHashMismatch naming inventory_sha256", err)
	}
	if fx.sink.calls != 0 {
		t.Errorf("sink calls = %d, want 0", fx.sink.calls)
	}
}

// A plan for one customer must not run against another customer's record.
// The positive control runs the unchanged config first. In both cases the log
// bytes stay as they were.
func TestExecute_CustomerMismatch(t *testing.T) {
	cases := []struct {
		name  string
		edit  func(*Config)
		field string
	}{
		{"customer_id", func(c *Config) { c.CustomerID = "other-customer" }, "customer_id"},
		{"customer_sha256", func(c *Config) { c.CustomerSHA256 = hex64("7") }, "customer_sha256"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fx := newFixture(t)
			before, err := os.ReadFile(fx.cfg.LogPath)
			if err != nil {
				t.Fatal(err)
			}
			c.edit(&fx.cfg)
			_, err = Execute(context.Background(), fx.cfg)
			if !errors.Is(err, ErrHashMismatch) || !strings.Contains(err.Error(), c.field) {
				t.Fatalf("err = %v, want ErrHashMismatch naming %s", err, c.field)
			}
			after, err := os.ReadFile(fx.cfg.LogPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) {
				t.Error("the log changed")
			}
			if fx.sink.calls != 0 {
				t.Errorf("sink calls = %d, want 0", fx.sink.calls)
			}
		})
	}
	// Positive control: the unchanged config runs, so the refusal above
	// comes from the edited field.
	fx := newFixture(t)
	if _, err := Execute(context.Background(), fx.cfg); err != nil {
		t.Fatalf("control: %v", err)
	}
	if fx.sink.calls != 1 {
		t.Errorf("control: sink calls = %d, want 1", fx.sink.calls)
	}
}

func TestExecute_OTInInventoryRefused(t *testing.T) {
	people := loadPeople(t, peopleCSV(""))
	inv, _, err := asset.Load(strings.NewReader(inventoryCSV))
	if err != nil {
		t.Fatal(err)
	}
	// Alex seals by hand an item that claims needs-approval and class it for
	// an asset that the inventory classes as OT. This stands in for a defect in Build.
	hk := asset.CollectionHostKey(hex64("1"))
	body := plan.Body{
		Format: plan.Format, PlanID: strings.Repeat("c", 32), CreatedAt: now,
		OperatorKeyID: envelope.KeyID(pubOf(kOp)), ToolVersion: "fiach-test",
		ZipSHA256: hex64("1"), CollectorSHA256: hex64("2"), InventorySHA256: inv.SHA256(),
		PeopleSHA256: people.SHA256(), CustomerID: "acme-water", CustomerSHA256: hex64("6"),
		PolicyHash: hex64("5"),
		Items: []plan.Item{{
			RequestID: strings.Repeat("d", 32), FindingID: hex64("a"), AssetID: "WS-ENG-01", HostKey: hk,
			AssetClass: "it", Verdict: "needs-approval", Reason: "critical-asset", Action: "kill-process",
			Target:       approval.Target{Kind: "process", PID: 4312, ProcessStart: now.Add(-time.Hour)},
			EvidenceHash: hex64("e"), ObservedAt: now.Add(-time.Minute),
		}},
	}
	raw, err := envelope.Seal(plan.Domain, kOp, body)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := plan.Read(raw, people)
	if err != nil {
		t.Fatal(err)
	}
	fx := finish(t, people, inv, raw, signed, true)
	// Positive control: the same fixture with an IT asset passes (see the happy test),
	// and here the token itself verifies, so only CheckAsset can refuse.
	if _, err := approval.Verify(fx.cfg.Token, people, fx.req, signed.Operator, now); err != nil {
		t.Fatalf("token should verify: %v", err)
	}
	// CheckAsset returns a plain error, so compare its text.
	want := plan.CheckAsset(signed.Body.Items[0], inv)
	if want == nil {
		t.Fatal("control: CheckAsset accepted the OT asset")
	}
	if _, err := Execute(context.Background(), fx.cfg); err == nil || err.Error() != want.Error() {
		t.Fatalf("err = %v, want the CheckAsset error %v", err, want)
	}
	if fx.sink.calls != 0 {
		t.Errorf("sink calls = %d, want 0", fx.sink.calls)
	}
	if k := kinds(readLog(t, fx.cfg.LogPath)); len(k) != 2 {
		t.Errorf("log kinds = %v, want init and proposal only", k)
	}
}

func TestExecute_IntentFailureNeverCallsSink(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: file mode 0400 does not stop a write, so this test cannot fail the intent append")
	}
	fx := newFixture(t)
	if err := os.Chmod(fx.cfg.LogPath, 0o400); err != nil {
		t.Fatal(err)
	}
	if _, err := Execute(context.Background(), fx.cfg); err == nil {
		t.Fatal("Execute succeeded with a read-only log")
	}
	if fx.sink.calls != 0 {
		t.Errorf("sink calls = %d, want 0", fx.sink.calls)
	}
	// Positive control: with a writable log the same sink counts 1.
	if err := os.Chmod(fx.cfg.LogPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Execute(context.Background(), fx.cfg); err != nil {
		t.Fatal(err)
	}
	if fx.sink.calls != 1 {
		t.Errorf("control: sink calls = %d, want 1", fx.sink.calls)
	}
}

func TestExecute_SinkErrorRecordsUnknown(t *testing.T) {
	fx := newFixture(t)
	fx.cfg.Sink = failing{}
	out, err := Execute(context.Background(), fx.cfg)
	if !errors.Is(err, ErrSinkFailed) {
		t.Fatalf("err = %v, want ErrSinkFailed", err)
	}
	if strings.Contains(err.Error(), "secret") {
		t.Errorf("error carries sink text: %v", err)
	}
	es := readLog(t, fx.cfg.LogPath)
	if want := []actionlog.Kind{actionlog.KindInit, actionlog.KindProposal, actionlog.KindIntent, actionlog.KindResult}; !reflect.DeepEqual(kinds(es), want) {
		t.Fatalf("log kinds = %v", kinds(es))
	}
	var res Result
	if err := json.Unmarshal(es[3].Payload, &res); err != nil {
		t.Fatal(err)
	}
	if res != (Result{RequestID: fx.item.RequestID, Delivery: DeliveryUnknown, Error: "sink-failed"}) {
		t.Errorf("result = %+v", res)
	}
	// A bare error cannot prove that nothing left the host, so the old
	// "sent" member must be gone from the payload.
	if raw := string(es[3].Payload); !strings.Contains(raw, `"delivery":"unknown"`) || strings.Contains(raw, `"sent"`) {
		t.Errorf("result payload = %s", raw)
	}
	if out.Delivery != DeliveryUnknown {
		t.Errorf("out.Delivery = %q, want unknown", out.Delivery)
	}
	// The failed attempt consumed the token.
	fx.cfg.Sink = DryRunSink{}
	if _, err := Execute(context.Background(), fx.cfg); !errors.Is(err, ErrAlreadyUsed) {
		t.Errorf("retry err = %v, want ErrAlreadyUsed", err)
	}
}

func TestDryRunSink_RefusesUnknownAction(t *testing.T) {
	fx := newFixture(t)
	good := Action{RequestID: fx.item.RequestID, Item: fx.item}
	if _, err := (DryRunSink{}).Send(context.Background(), good); err != nil {
		t.Fatalf("control: %v", err)
	}
	bad := good
	bad.Item.Action = "reboot"
	if _, err := (DryRunSink{}).Send(context.Background(), bad); err == nil {
		t.Fatal("reboot accepted")
	}
}

func TestExecute_LogKeyMustMatchPeopleList(t *testing.T) {
	fx := newFixture(t)
	before, err := os.ReadFile(fx.cfg.LogPath)
	if err != nil {
		t.Fatal(err)
	}
	fx.cfg.LogKey = privKey(0x7e)
	if _, err := Execute(context.Background(), fx.cfg); err == nil {
		t.Fatal("Execute accepted a log key that is not in the people list")
	}
	if fx.sink.calls != 0 {
		t.Errorf("sink calls = %d, want 0", fx.sink.calls)
	}
	after, err := os.ReadFile(fx.cfg.LogPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Error("log changed")
	}
}

// plainSink has no DryRun method.
type plainSink struct{ calls int }

func (p *plainSink) Send(ctx context.Context, a Action) (Outcome, error) {
	p.calls++
	return DryRunSink{}.Send(ctx, a)
}

func TestExecute_SinkWithoutDryRunMethodIsNotDryRun(t *testing.T) {
	fx := newFixture(t)
	ps := &plainSink{}
	fx.cfg.Sink = ps
	if _, err := Execute(context.Background(), fx.cfg); err != nil {
		t.Fatal(err)
	}
	es := readLog(t, fx.cfg.LogPath)
	var in Intent
	if err := json.Unmarshal(es[2].Payload, &in); err != nil {
		t.Fatal(err)
	}
	if in.DryRun || ps.calls != 1 {
		t.Errorf("DryRun = %v, calls = %d", in.DryRun, ps.calls)
	}
}

func TestExecute_UndecodablePayloadRefused(t *testing.T) {
	for _, k := range []actionlog.Kind{actionlog.KindProposal, actionlog.KindIntent} {
		fx := newFixture(t)
		l := openLog(t, fx.cfg)
		// A signed entry whose payload is a string, not an object.
		if _, err := l.Append(k, now, "not an object"); err != nil {
			t.Fatal(err)
		}
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
		_, err := Execute(context.Background(), fx.cfg)
		if !errors.Is(err, ErrBadPayload) {
			t.Errorf("kind %s: err = %v, want ErrBadPayload", k, err)
		}
		if fx.sink.calls != 0 {
			t.Errorf("kind %s: sink calls = %d, want 0", k, fx.sink.calls)
		}
	}
}

func TestDeliver_IntentWriteFailureNeverCallsSink(t *testing.T) {
	fx := newFixture(t)
	tok, err := approval.Verify(fx.cfg.Token, fx.cfg.People, fx.req, fx.signed.Operator, now)
	if err != nil {
		t.Fatal(err)
	}
	// Positive control: an open log reaches the sink.
	open, err := actionlog.Open(fx.cfg.LogPath, kLog)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := deliver(context.Background(), fx.cfg, open, tok, fx.signed, fx.item, now); err != nil {
		t.Fatal(err)
	}
	if err := open.Close(); err != nil {
		t.Fatal(err)
	}
	if fx.sink.calls != 1 {
		t.Fatalf("control: sink calls = %d, want 1", fx.sink.calls)
	}
	closed, err := actionlog.Open(fx.cfg.LogPath, kLog)
	if err != nil {
		t.Fatal(err)
	}
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := deliver(context.Background(), fx.cfg, closed, tok, fx.signed, fx.item, now); err == nil {
		t.Fatal("deliver succeeded with a closed log")
	}
	if fx.sink.calls != 1 {
		t.Errorf("sink calls = %d, want still 1", fx.sink.calls)
	}
}

func TestExecute_LockHeldRefused(t *testing.T) {
	fx := newFixture(t)
	lock := fx.cfg.LogPath + ".lock"
	if err := os.WriteFile(lock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(fx.cfg.LogPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Execute(context.Background(), fx.cfg); !errors.Is(err, ErrLogLocked) {
		t.Fatalf("err = %v, want ErrLogLocked", err)
	}
	after, err := os.ReadFile(fx.cfg.LogPath)
	if err != nil {
		t.Fatal(err)
	}
	if fx.sink.calls != 0 || !bytes.Equal(before, after) {
		t.Errorf("sink calls = %d, log changed = %v", fx.sink.calls, !bytes.Equal(before, after))
	}
	if _, err := os.Stat(lock); err != nil {
		t.Errorf("lock not left in place: %v", err)
	}
	// Positive control: with no lock, Execute runs and removes its own lock.
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	if _, err := Execute(context.Background(), fx.cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(lock); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("lock left behind: %v", err)
	}
}

// A proposal counts only for the plan and the verdict it was logged for.
func TestExecute_ProposalMustMatchPlanAndVerdict(t *testing.T) {
	base := newFixture(t)
	reqID := base.item.RequestID
	for name, p := range map[string]plan.Proposal{
		"other plan hash": {RequestID: reqID, PlanHash: hex64("9"), Verdict: "needs-approval"},
		"other verdict":   {RequestID: reqID, PlanHash: base.signed.Hash, Verdict: "refuse"},
		"no plan hash":    {RequestID: reqID, Verdict: "needs-approval"},
	} {
		t.Run(name, func(t *testing.T) {
			fx := finish(t, base.cfg.People, base.cfg.Inventory, base.cfg.Plan, base.signed, false)
			l := openLog(t, fx.cfg)
			if _, err := l.Append(actionlog.KindProposal, now, p); err != nil {
				t.Fatal(err)
			}
			if err := l.Close(); err != nil {
				t.Fatal(err)
			}
			pinHead(t, &fx.cfg)
			if _, err := Execute(context.Background(), fx.cfg); !errors.Is(err, ErrNoProposal) {
				t.Fatalf("err = %v, want ErrNoProposal", err)
			}
			if fx.sink.calls != 0 {
				t.Errorf("sink calls = %d, want 0", fx.sink.calls)
			}
		})
	}
	// Positive control: the proposal that LogProposals writes is accepted.
	if _, err := Execute(context.Background(), base.cfg); err != nil {
		t.Fatalf("control: %v", err)
	}
}

// An init entry at seq 1 is not a proposal or an intent, so scanLog skips
// it and still finds the proposal behind it.
func TestScanLog_SkipsInitAtSeqOne(t *testing.T) {
	k := privKey(1)
	path := filepath.Join(t.TempDir(), "a.jsonl")
	l, err := actionlog.Open(path, k)
	if err != nil {
		t.Fatal(err)
	}
	appendInit(t, l, "acme-water")
	proposal := map[string]string{"request_id": "r1", "plan_hash": "h1", "verdict": "needs-approval"}
	if _, err := l.Append(actionlog.KindProposal, now, proposal); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path) //nolint:gosec // a test temp file
	if err != nil {
		t.Fatal(err)
	}
	pub := ed25519.PublicKey(k[ed25519.SeedSize:])
	if err := scanLog(bytes.NewReader(b), pub, actionlog.Head{}, "acme-water", "r1", "h1"); err != nil {
		t.Fatalf("control: scanLog after init: %v", err)
	}
	if err := scanLog(bytes.NewReader(b), pub, actionlog.Head{}, "acme-water", "r2", "h1"); !errors.Is(err, ErrNoProposal) {
		t.Fatalf("unknown request: err = %v, want ErrNoProposal", err)
	}
}

// logWithout makes a fixture whose log holds the proposals but starts with
// the entry that firstEntry appends (nil: no init at all).
func logWithout(t *testing.T, base *fixture, first func(*actionlog.Log)) *fixture {
	t.Helper()
	fx := finish(t, base.cfg.People, base.cfg.Inventory, base.cfg.Plan, base.signed, false)
	l, err := actionlog.Open(fx.cfg.LogPath, kLog)
	if err != nil {
		t.Fatal(err)
	}
	if first != nil {
		first(l)
	}
	if err := plan.LogProposals(l, base.signed, now); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	pinHead(t, &fx.cfg)
	return fx
}

func TestExecute_RefusesLogWithoutInit(t *testing.T) {
	base := newFixture(t)
	fx := logWithout(t, base, nil)
	before, err := os.ReadFile(fx.cfg.LogPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Execute(context.Background(), fx.cfg); !errors.Is(err, ErrNoLogInit) {
		t.Fatalf("err = %v, want ErrNoLogInit", err)
	}
	after, err := os.ReadFile(fx.cfg.LogPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) || fx.sink.calls != 0 {
		t.Errorf("log changed = %v, sink calls = %d", !bytes.Equal(before, after), fx.sink.calls)
	}
	// Positive control: the same proposals behind a valid init run.
	ok := logWithout(t, base, func(l *actionlog.Log) { appendInit(t, l, "acme-water") })
	if _, err := Execute(context.Background(), ok.cfg); err != nil {
		t.Fatalf("control: %v", err)
	}
}

func TestExecute_RefusesForeignInit(t *testing.T) {
	base := newFixture(t)
	fx := logWithout(t, base, func(l *actionlog.Log) { appendInit(t, l, "other-water") })
	before, err := os.ReadFile(fx.cfg.LogPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Execute(context.Background(), fx.cfg); !errors.Is(err, ErrNoLogInit) {
		t.Fatalf("err = %v, want ErrNoLogInit", err)
	}
	after, err := os.ReadFile(fx.cfg.LogPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) || fx.sink.calls != 0 {
		t.Errorf("log changed = %v, sink calls = %d", !bytes.Equal(before, after), fx.sink.calls)
	}
	// Positive control: the init for the plan's customer runs.
	ok := logWithout(t, base, func(l *actionlog.Log) { appendInit(t, l, "acme-water") })
	if _, err := Execute(context.Background(), ok.cfg); err != nil {
		t.Fatalf("control: %v", err)
	}
}

// A failed sink still wrote an intent and a result, so the head must reach
// the caller: the change ticket needs it.
func TestExecute_SinkFailureKeepsHead(t *testing.T) {
	fx := newFixture(t)
	fx.cfg.Sink = failing{}
	out, err := Execute(context.Background(), fx.cfg)
	if !errors.Is(err, ErrSinkFailed) {
		t.Fatalf("err = %v, want ErrSinkFailed", err)
	}
	es := readLog(t, fx.cfg.LogPath)
	last := es[len(es)-1]
	if want := (actionlog.Head{Seq: last.Seq, Hash: last.Hash}); out.Head != want {
		t.Fatalf("Head = %+v, want %+v", out.Head, want)
	}
	// Positive control: a working sink gives the same kind of head.
	ok := newFixture(t)
	good, err := Execute(context.Background(), ok.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if good.Head.Seq != last.Seq {
		t.Fatalf("control Head.Seq = %d, want %d", good.Head.Seq, last.Seq)
	}
}

func TestDelivery(t *testing.T) {
	tests := []struct {
		name string
		out  Outcome
		err  error
		want Delivery
	}{
		{"sent, no error", Outcome{Sent: true}, nil, DeliverySent},
		{"not sent, no error", Outcome{Sent: false}, nil, DeliveryNotSent},
		{"ErrNotSent wrapped", Outcome{}, fmt.Errorf("x: %w", ErrNotSent), DeliveryNotSent},
		{"bare error", Outcome{}, errors.New("timeout"), DeliveryUnknown},
		// A sink that reports Sent and an error contradicts itself, for
		// example a server that took the request before the stream dropped.
		// The log does not trust either half: the operator checks the host.
		{"sent with error", Outcome{Sent: true}, errors.New("timeout"), DeliveryUnknown},
		{"sent with ErrNotSent", Outcome{Sent: true}, fmt.Errorf("x: %w", ErrNotSent), DeliveryUnknown},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := delivery(tc.out, tc.err); got != tc.want {
				t.Errorf("delivery = %q, want %q", got, tc.want)
			}
		})
	}
}

// closingSink closes the log during Send and then fails, so the result
// append fails too.
type closingSink struct{ log *actionlog.Log }

func (c closingSink) Send(context.Context, Action) (Outcome, error) {
	if err := c.log.Close(); err != nil {
		return Outcome{}, err
	}
	return Outcome{}, errors.New("sink says /secret/\u202epath")
}

func TestExecute_SinkClosesLog(t *testing.T) {
	fx := newFixture(t)
	tok, err := approval.Verify(fx.cfg.Token, fx.cfg.People, fx.req, fx.signed.Operator, now)
	if err != nil {
		t.Fatal(err)
	}
	l, err := actionlog.Open(fx.cfg.LogPath, kLog)
	if err != nil {
		t.Fatal(err)
	}
	fx.cfg.Sink = closingSink{log: l}
	_, err = deliver(context.Background(), fx.cfg, l, tok, fx.signed, fx.item, now)
	if !errors.Is(err, ErrSinkFailed) {
		t.Fatalf("err = %v, want ErrSinkFailed", err)
	}
	if !strings.Contains(err.Error(), "write result") {
		t.Errorf("err = %v, want it to name write result", err)
	}
	if strings.Contains(err.Error(), "secret") {
		t.Errorf("error carries sink text: %v", err)
	}
}

// tickingClock returns t, t+1s, t+2s and so on, and counts its calls.
type tickingClock struct{ n int }

func (c *tickingClock) Now() time.Time {
	c.n++
	return now.Add(time.Duration(c.n-1) * time.Second)
}

// clockSink records the clock count when Send runs.
type clockSink struct {
	clock       *tickingClock
	callsAtSend int
	calls       int
}

func (s *clockSink) Send(context.Context, Action) (Outcome, error) {
	s.calls++
	s.callsAtSend = s.clock.n
	return Outcome{}, nil
}

func (s *clockSink) DryRun() bool { return true }

func TestExecute_ResultTimeAfterSend(t *testing.T) {
	fx := newFixture(t)
	clock := &tickingClock{}
	sink := &clockSink{clock: clock}
	fx.cfg.Now, fx.cfg.Sink = clock.Now, sink
	if _, err := Execute(context.Background(), fx.cfg); err != nil {
		t.Fatal(err)
	}
	es := readLog(t, fx.cfg.LogPath)
	intent, result := es[len(es)-2], es[len(es)-1]
	if intent.Kind != actionlog.KindIntent || result.Kind != actionlog.KindResult {
		t.Fatalf("kinds = %v", kinds(es))
	}
	if !result.Time.After(intent.Time) {
		t.Errorf("result time %v is not after intent time %v", result.Time, intent.Time)
	}
	// The clock reading seen when Send ran is callsAtSend-1 seconds from now.
	seen := now.Add(time.Duration(sink.callsAtSend-1) * time.Second)
	if !result.Time.After(seen) {
		t.Errorf("result time %v is not after the clock at Send %v", result.Time, seen)
	}
}

func TestExecute_IntentWithOtherPlanHashStillRefused(t *testing.T) {
	// Control: without the extra intent the run reaches the sink.
	ctl := newFixture(t)
	if _, err := Execute(context.Background(), ctl.cfg); err != nil {
		t.Fatal(err)
	}
	if ctl.sink.calls != 1 {
		t.Fatalf("control sink calls = %d, want 1", ctl.sink.calls)
	}
	fx := newFixture(t)
	l := openLog(t, fx.cfg)
	if _, err := l.Append(actionlog.KindIntent, now, Intent{RequestID: fx.item.RequestID, PlanHash: hex64("9")}); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Execute(context.Background(), fx.cfg); !errors.Is(err, ErrAlreadyUsed) {
		t.Fatalf("err = %v, want ErrAlreadyUsed", err)
	}
	if fx.sink.calls != 0 {
		t.Errorf("sink calls = %d, want 0", fx.sink.calls)
	}
}

func TestExecute_NilClockRefused(t *testing.T) {
	fx := newFixture(t)
	before, err := os.ReadFile(fx.cfg.LogPath)
	if err != nil {
		t.Fatal(err)
	}
	fx.cfg.Now = nil
	if _, err := Execute(context.Background(), fx.cfg); err == nil || !strings.Contains(err.Error(), "Config.Now is nil") {
		t.Fatalf("err = %v, want a nil-clock error", err)
	}
	after, err := os.ReadFile(fx.cfg.LogPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Error("log changed with a nil clock")
	}
	if fx.sink.calls != 0 {
		t.Errorf("sink calls = %d, want 0", fx.sink.calls)
	}
	// Control: the same config with a clock reaches the sink.
	fx.cfg.Now = fixedClock(now)
	if _, err := Execute(context.Background(), fx.cfg); err != nil {
		t.Fatal(err)
	}
	if fx.sink.calls != 1 {
		t.Errorf("control sink calls = %d, want 1", fx.sink.calls)
	}
}

// tokenRequestID must refuse a validly signed `null` token body. It must not
// return an empty request ID with a nil error.
func TestTokenRequestID_RefusesSignedNullBody(t *testing.T) {
	fx := newFixture(t)
	// Positive control: the good token gives its request ID.
	id, err := tokenRequestID(fx.cfg)
	if err != nil || id != fx.item.RequestID {
		t.Fatalf("control: id = %q, err = %v", id, err)
	}
	null, err := envelope.Seal(approval.TokenDomain, kSam, nil)
	if err != nil {
		t.Fatal(err)
	}
	fx.cfg.Token = null
	id, err = tokenRequestID(fx.cfg)
	if err == nil {
		t.Fatalf("accepted a signed null body with request ID %q", id)
	}
	if !strings.Contains(err.Error(), "no request_id") {
		t.Fatalf("err = %v, want the no request_id text", err)
	}
}
