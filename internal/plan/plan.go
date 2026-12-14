// Package plan is the operator-signed plan file: for each finding of one
// collection, the decision that policy.Decide made. The approver reads the
// plan, and the responder acts only on an item that the plan lists.
//
// A plan covers one collection, so one host. The file is an envelope under
// the domain "fiach/plan/v1/". Read is strict: it never repairs.
package plan

import (
	"cmp"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/oit-cyber/fiach/internal/actionlog"
	"github.com/oit-cyber/fiach/internal/approval"
	"github.com/oit-cyber/fiach/internal/asset"
	"github.com/oit-cyber/fiach/internal/detect"
	"github.com/oit-cyber/fiach/internal/envelope"
	"github.com/oit-cyber/fiach/internal/policy"
	"github.com/oit-cyber/fiach/internal/trust"
)

// Wire constants and limits.
const (
	Format = "fiach.plan.v1"
	// Domain is the signing domain. A token can never pass as a plan.
	Domain = "fiach/plan/v1/"
	// MaxPlanBytes is the size limit on a plan file.
	MaxPlanBytes = 1 << 20
	// MaxItems is the most items in one plan.
	MaxItems = 1000

	// MaxToolVersion is the limit on tool_version. A VCS build names itself
	// with a pseudo-version, a 40-byte revision and a modified mark: 92 bytes
	// for a dirty tree. The old limit of 64 refused every such build.
	MaxToolVersion = 128
	maxReasonBytes = 64

	// MaxFilePathBytes is the limit on a target file path. The largest real
	// OS path is 32767 UTF-16 units on Windows, 3 bytes each in UTF-8.
	// A smaller cap would let an attacker pick a long path so that a size
	// rule drops the item.
	MaxFilePathBytes = 98301
)

// ReasonPlanSizeLimit is the reason of an item that Build refused because
// its file path did not fit in the plan. policy.Decide never gives it: it is
// a rule of the plan, so this package owns it.
const ReasonPlanSizeLimit = "plan-size-limit"

// ReasonUnknownOS is the reason of a quarantine item that Build refused
// because the host OS has no known quarantine destination. Like
// ReasonPlanSizeLimit, it is a rule of the plan, not of policy.Decide.
const ReasonUnknownOS = "unknown-os"

// The host OS values that the plan knows. They match the OS value of the
// collector's client_info.json byte for byte. That value comes from the
// host, so it is hostile: Build never folds case and never trims space.
const (
	OSWindows = "windows"
	OSLinux   = "linux"
)

// QuarantineDest returns the path where the host moves a quarantined file,
// and true. It returns false for any OS other than OSWindows or OSLinux, and
// for a hash that is not 64 lowercase hex, so the path never holds a byte
// that the host chose. The approver signs this path in the rendered diff.
func QuarantineDest(os, sha256 string) (string, bool) {
	if !isHex(sha256, 64) {
		return "", false
	}
	switch os {
	case OSWindows:
		return `C:\ProgramData\Fiach\Quarantine\` + sha256 + ".quarantine", true
	case OSLinux:
		return "/var/lib/fiach/quarantine/" + sha256 + ".quarantine", true
	}
	return "", false
}

// ErrTooLarge means the plan is over MaxPlanBytes.
var ErrTooLarge = errors.New("plan: the plan is larger than MaxPlanBytes")

// ErrNotOperator means the signing key does not hold the operator role.
var ErrNotOperator = errors.New("plan: signer does not hold the operator role")

// Class is the asset class that a plan records. Its JSON form is "it" or "ot".
type Class string

// The two asset classes.
const (
	ClassIT Class = "it"
	ClassOT Class = "ot"
)

// The wire names of the actions. Every package takes them from here.
const (
	ActionKill       = "kill-process"
	ActionQuarantine = "quarantine-file"
	ActionIsolate    = "isolate-host"
)

// KnownAction reports whether a is one of the three action names, byte-exact.
func KnownAction(a string) bool {
	return a == ActionKill || a == ActionQuarantine || a == ActionIsolate
}

// Item is one decision. The plan holds no display text: a diff is rendered
// from these fields only.
type Item struct {
	RequestID  string `json:"request_id"`
	FindingID  string `json:"finding_id"`
	AssetID    string `json:"asset_id"` // inventory ID, or the claimed ID of an unverified host
	HostKey    string `json:"host_key"`
	AssetClass Class  `json:"asset_class"`
	Verdict    string `json:"verdict"`
	Reason     string `json:"reason"`
	// Concerns lists every check that policy.Concerns reports, in check
	// order. Only a needs-approval item has any. Reason keeps what Decide
	// returned, and the action log records that.
	Concerns []string `json:"concerns,omitempty"`
	Action   string   `json:"action"`
	// Target keeps the file path byte-exact.
	Target approval.Target `json:"target"`
	// TargetOS is the host OS that fixes the quarantine destination. Only a
	// needs-approval quarantine item has it, and then QuarantineDest names
	// the destination that the approver sees.
	TargetOS string `json:"target_os,omitzero"`
	// PathOmitted means Build removed Target.FilePath so that the plan fits
	// MaxPlanBytes. The evidence record still holds the path.
	PathOmitted  bool      `json:"path_omitted,omitzero"`
	EvidenceHash string    `json:"evidence_hash"`
	ObservedAt   time.Time `json:"observed_at"`
}

// Body is the signed body. Field order is the wire order.
type Body struct {
	Format          string    `json:"format"`
	PlanID          string    `json:"plan_id"`
	CreatedAt       time.Time `json:"created_at"`
	OperatorKeyID   string    `json:"operator_key_id"`
	ToolVersion     string    `json:"tool_version"`
	ZipSHA256       string    `json:"zip_sha256"`
	CollectorSHA256 string    `json:"collector_sha256"`
	InventorySHA256 string    `json:"inventory_sha256"`
	PeopleSHA256    string    `json:"people_sha256"`
	CustomerID      string    `json:"customer_id"`
	CustomerSHA256  string    `json:"customer_sha256"`
	PolicyHash      string    `json:"policy_hash"`
	Items           []Item    `json:"items"`
}

// Signed is a plan that Build wrote or Read accepted.
type Signed struct {
	Body Body
	// Hash is envelope.Hash of the signed body bytes. Tokens bind it.
	Hash     string
	Operator approval.Person
}

// Input is what Build needs. Host is the one host of the collection.
type Input struct {
	Findings        []detect.Finding
	Host            asset.Asset
	Policy          policy.Policy
	Now             time.Time
	ToolVersion     string
	ZipSHA256       string
	CollectorSHA256 string
	InventorySHA256 string
	// HostOS is the OS that the collector reported. It is hostile input: only
	// an exact OSWindows or OSLinux gives a quarantine destination.
	HostOS string
	// CustomerID and CustomerSHA256 come from the verified customer record.
	CustomerID     string
	CustomerSHA256 string
	People         *approval.People
	// Rand gives the plan ID and the request IDs. Nil means crypto/rand.
	Rand io.Reader
}

// ActionName is the wire name of an action. It is "" for no action.
func ActionName(k detect.ActionKind) string {
	switch k {
	case detect.ActionKillProcess:
		return ActionKill
	case detect.ActionQuarantineFile:
		return ActionQuarantine
	case detect.ActionIsolateHost:
		return ActionIsolate
	}
	return ""
}

func targetKindName(k detect.TargetKind) string {
	switch k {
	case detect.TargetProcess:
		return "process"
	case detect.TargetFile:
		return "file"
	}
	return ""
}

// Build decides every finding and signs the plan with the operator key. It
// checks the operator role first, so a key without it yields no bytes. The
// result is read back through Read, so Build never returns a plan that Read
// would refuse.
func Build(in Input, operatorKey ed25519.PrivateKey) ([]byte, Signed, error) {
	if len(operatorKey) != ed25519.PrivateKeySize {
		return nil, Signed{}, errors.New("plan: operator key has the wrong length")
	}
	keyID := envelope.KeyID(ed25519.PublicKey(operatorKey[ed25519.SeedSize:]))
	operator, ok := in.People.Key(keyID)
	if !ok || !operator.Roles.Has(approval.RoleOperator) {
		return nil, Signed{}, ErrNotOperator
	}
	if len(in.Findings) > MaxItems {
		return nil, Signed{}, fmt.Errorf("plan: more than %d findings", MaxItems)
	}
	ids := make(map[string]bool, len(in.Findings))
	for _, f := range in.Findings {
		if ids[f.ID] {
			return nil, Signed{}, errors.New("plan: two findings have the same finding ID")
		}
		ids[f.ID] = true
	}
	rnd := in.Rand
	if rnd == nil {
		rnd = rand.Reader
	}
	planID, err := randomID(rnd)
	if err != nil {
		return nil, Signed{}, err
	}

	items := make([]Item, 0, len(in.Findings))
	for _, f := range in.Findings {
		it, err := decide(in, f, rnd)
		if err != nil {
			return nil, Signed{}, err
		}
		items = append(items, it)
	}
	slices.SortFunc(items, func(a, b Item) int {
		switch {
		case a.FindingID < b.FindingID:
			return -1
		case a.FindingID > b.FindingID:
			return 1
		}
		return 0
	})

	body := Body{
		Format: Format, PlanID: planID, CreatedAt: in.Now.UTC(), OperatorKeyID: keyID,
		ToolVersion: in.ToolVersion, ZipSHA256: in.ZipSHA256, CollectorSHA256: in.CollectorSHA256,
		InventorySHA256: in.InventorySHA256, PeopleSHA256: in.People.SHA256(),
		CustomerID: in.CustomerID, CustomerSHA256: in.CustomerSHA256,
		PolicyHash: in.Policy.Hash(), Items: items,
	}
	raw, err := envelope.Seal(Domain, operatorKey, body)
	if err != nil {
		return nil, Signed{}, err
	}
	if len(raw) > MaxPlanBytes {
		// Long paths are attacker-chosen. Refusing the whole plan would let them
		// stop every action on the host, so drop paths until the plan fits.
		if err := omitPaths(body.Items, len(raw)-MaxPlanBytes); err != nil {
			return nil, Signed{}, err
		}
		if raw, err = envelope.Seal(Domain, operatorKey, body); err != nil {
			return nil, Signed{}, err
		}
	}
	// At the current limits this cannot occur: MaxItems items with no path
	// and 64-byte asset IDs stay far below MaxPlanBytes. The check stays so
	// that a later limit change fails with a named error.
	if len(raw) > MaxPlanBytes {
		return nil, Signed{}, fmt.Errorf("%w: %d findings with every file path omitted; split them by host", ErrTooLarge, len(in.Findings))
	}
	s, err := Read(raw, in.People)
	if err != nil {
		return nil, Signed{}, fmt.Errorf("plan: built plan fails its own check: %w", err)
	}
	return raw, s, nil
}

// omitPaths removes file paths from items, in shedFirst order, until the
// encoded items are at least excess bytes smaller. It counts each saving
// exactly, as the difference of the item's encoded size, so it omits no more
// paths than it must.
func omitPaths(items []Item, excess int) error {
	order := make([]int, 0, len(items))
	for i, it := range items {
		if it.Target.Kind == "file" && it.Target.FilePath != "" {
			order = append(order, i)
		}
	}
	slices.SortStableFunc(order, func(a, b int) int { return shedFirst(items[a], items[b]) })
	for _, i := range order {
		if excess <= 0 {
			return nil
		}
		smaller := withoutPath(items[i])
		before, err := encodedSize(items[i])
		if err != nil {
			return err
		}
		after, err := encodedSize(smaller)
		if err != nil {
			return err
		}
		if after >= before {
			continue // a short path costs less than the marker that replaces it
		}
		items[i] = smaller
		excess -= before - after
	}
	return nil
}

// withoutPath returns it with no file path. An item that is not refused
// becomes refused, because a file target without a path is not exact. A
// refused item keeps its reason, so an OT item keeps its recovery text.
func withoutPath(it Item) Item {
	it.Target.FilePath = ""
	it.PathOmitted = true
	if it.Verdict != policy.Refuse.String() {
		it.Verdict = policy.Refuse.String()
		it.Reason = ReasonPlanSizeLimit
		it.Concerns = nil
		it.TargetOS = "" // only a needs-approval item names a destination
	}
	return it
}

func encodedSize(it Item) (int, error) {
	b, err := json.Marshal(it, json.Deterministic(true))
	if err != nil {
		return 0, fmt.Errorf("plan: encode item: %w", err)
	}
	return len(b), nil
}

// shedFirst orders two items that both carry a file path. It returns a
// negative number when a must lose its path before b, a positive number when
// b goes first, and 0 to keep the finding order.
//
// The rule decides which evidence the approver still sees in full when an
// attacker fills a host with long paths. A refused item is a record only, so
// refused items go first and no action is lost while a refused path remains.
// Inside each group the longest path goes first, so the fewest paths are
// lost. Only a file target carries a path, and detect proposes quarantine for
// every file target, so a kill item never reaches here. An isolate item with
// a file target could, but detect does not propose one today.
func shedFirst(a, b Item) int {
	refused := policy.Refuse.String()
	if aRef, bRef := a.Verdict == refused, b.Verdict == refused; aRef != bRef {
		if aRef {
			return -1
		}
		return 1
	}
	return cmp.Compare(len(b.Target.FilePath), len(a.Target.FilePath))
}

func decide(in Input, f detect.Finding, rnd io.Reader) (Item, error) {
	kind := targetKindName(f.Target.Kind)
	action := ActionName(f.Proposed)
	if kind == "" || action == "" {
		return Item{}, errors.New("plan: finding has no target kind or no action")
	}
	id, err := randomID(rnd)
	if err != nil {
		return Item{}, err
	}
	d := policy.Decide(f, in.Host, in.Policy, policy.WindowState{}, in.Now)
	assetID, class := in.Host.ID, ClassOT
	if in.Host.Unverified {
		assetID = in.Host.ClaimedID
	}
	if in.Host.Class == asset.ClassIT {
		class = ClassIT
	}
	var concerns []string
	if d.Verdict == policy.NeedsApproval {
		for _, r := range policy.Concerns(f, in.Host, in.Policy, in.Now) {
			concerns = append(concerns, string(r))
		}
	}
	t := f.Target
	if kind != "file" {
		// Only a file target is named by its path. A path on any other target
		// is not part of its identity, and a long one would only fill the plan.
		t.FilePath = ""
	}
	it := Item{
		RequestID: id, FindingID: f.ID, AssetID: assetID, HostKey: f.HostKey, AssetClass: class,
		Verdict: d.Verdict.String(), Reason: string(d.Reason), Concerns: concerns, Action: action,
		Target: approval.Target{
			Kind: kind, PID: t.PID, ProcessStart: t.ProcessStart.UTC(),
			FilePath: t.FilePath, FileSHA256: t.FileSHA256,
		},
		EvidenceHash: f.EvidenceHash, ObservedAt: f.ObservedAt.UTC(),
	}
	if it.Verdict == policy.NeedsApproval.String() && action == ActionQuarantine {
		if _, ok := QuarantineDest(in.HostOS, it.Target.FileSHA256); ok {
			it.TargetOS = in.HostOS
		} else {
			// The approver cannot sign a destination that is not known.
			it.Verdict, it.Reason, it.Concerns = policy.Refuse.String(), ReasonUnknownOS, nil
		}
	}
	return it, nil
}

func randomID(r io.Reader) (string, error) {
	var b [16]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return "", fmt.Errorf("plan: random ID: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// Read checks raw against the people list and returns the plan. Order:
// frame and signature, operator role, strict decode, canonical form, then
// each field. It never repairs: any difference is an error.
func Read(raw []byte, people *approval.People) (Signed, error) {
	// Check the size before envelope.Open. Open refuses an oversize file too,
	// but its error does not wrap ErrTooLarge, which callers test for.
	if len(raw) > MaxPlanBytes {
		return Signed{}, fmt.Errorf("%w: %w", envelope.ErrMalformed, ErrTooLarge)
	}
	keyOf := func(id string) (ed25519.PublicKey, bool) {
		p, ok := people.Key(id)
		return p.Public, ok
	}
	bodyBytes, keyID, err := envelope.Open(Domain, raw, MaxPlanBytes, keyOf)
	if err != nil {
		return Signed{}, err
	}
	signer, _ := people.Key(keyID) // Open found it
	if !signer.Roles.Has(approval.RoleOperator) {
		return Signed{}, ErrNotOperator
	}

	var b Body
	if err := json.Unmarshal(bodyBytes, &b, json.RejectUnknownMembers(true)); err != nil {
		return Signed{}, bad("plan body does not decode")
	}
	// Open does not check the body form, so a re-marshal must equal the signed bytes.
	again, err := json.Marshal(b, json.Deterministic(true))
	if err != nil || string(again) != string(bodyBytes) {
		return Signed{}, bad("plan body is not in canonical form")
	}
	if rule := checkBody(b, keyID); rule != "" {
		return Signed{}, bad(rule)
	}
	return Signed{Body: b, Hash: envelope.Hash(Domain, bodyBytes), Operator: signer}, nil
}

func bad(rule string) error { return fmt.Errorf("%w: %s", envelope.ErrMalformed, rule) }

// checkBody returns the first rule that b breaks, or "".
func checkBody(b Body, keyID string) string {
	switch {
	case b.Format != Format:
		return "format is wrong"
	case !isHex(b.PlanID, 32):
		return "plan_id is not 32 lowercase hex"
	case b.CreatedAt.IsZero():
		return "created_at is missing"
	case b.OperatorKeyID != keyID:
		return "operator_key_id is not the signing key"
	case !printable(b.ToolVersion, MaxToolVersion):
		return "tool_version is not 1 to 128 printable ASCII bytes"
	case !trust.ValidCustomerID(b.CustomerID):
		return "customer_id is not 1 to 64 lowercase letters, digits and hyphens"
	case !isHex(b.ZipSHA256, 64), !isHex(b.CollectorSHA256, 64), !isHex(b.InventorySHA256, 64),
		!isHex(b.PeopleSHA256, 64), !isHex(b.CustomerSHA256, 64), !isHex(b.PolicyHash, 64):
		return "a hash field is not 64 lowercase hex"
	case len(b.Items) > MaxItems:
		return "too many items"
	}
	seen := make(map[string]bool, len(b.Items))
	for i, it := range b.Items {
		if rule := checkItem(it); rule != "" {
			return fmt.Sprintf("item %d: %s", i, rule)
		}
		first := b.Items[0]
		if it.AssetID != first.AssetID || it.HostKey != first.HostKey || it.AssetClass != first.AssetClass {
			return fmt.Sprintf("item %d: asset_id, host_key or asset_class differs from item 0 (one host per plan)", i)
		}
		if i > 0 && b.Items[i-1].FindingID >= it.FindingID {
			return fmt.Sprintf("item %d: finding_id is not in strict order", i)
		}
		if seen[it.RequestID] {
			return fmt.Sprintf("item %d: request_id repeats", i)
		}
		seen[it.RequestID] = true
	}
	return ""
}

func checkItem(it Item) string {
	switch {
	case !isHex(it.RequestID, 32):
		return "request_id is not 32 lowercase hex"
	case !isHex(it.FindingID, 64):
		return "finding_id is not 64 lowercase hex"
	case it.AssetID == "" || it.HostKey == "":
		return "asset_id or host_key is empty"
	case it.AssetClass != ClassIT && it.AssetClass != ClassOT:
		return "asset_class is not it or ot"
	case !validVerdict(it.Verdict):
		return "verdict is unknown"
	case it.AssetClass == ClassOT && it.Verdict != policy.Refuse.String():
		// Defence in depth. CheckAsset and the token are the real gates.
		// Policy refuses every OT asset today. If a later policy change
		// makes this rule fail, the alarm is intended: review the change.
		return "an ot item must be refused"
	case !printableLower(it.Reason, maxReasonBytes):
		return "reason is not 1 to 64 lowercase letters and hyphens"
	case !reasonMatchesVerdict(it.Reason, it.Verdict):
		return "reason does not match verdict"
	case !concernsValid(it.Concerns, it.Verdict):
		return "concerns are not a subset of the five concern reasons in check order, on a needs-approval item"
	case !KnownAction(it.Action):
		return "action is unknown"
	case it.Target.Kind != "process" && it.Target.Kind != "file":
		return "target kind is not process or file"
	case it.Verdict != policy.Refuse.String() && !targetFits(it.Action, it.Target):
		// A refused item may keep an inexact target as a record (policy
		// reason target-not-exact), so only the other verdicts need one.
		return it.Action + " needs an exact target"
	case !targetOSValid(it):
		return "target_os is set only on a needs-approval quarantine-file item, and must name a known OS; a plan made before target_os existed must be made again"
	case it.Reason == ReasonUnknownOS && it.Action != ActionQuarantine:
		return "unknown-os applies to a quarantine-file item only"
	case it.PathOmitted && it.Target.Kind != "file":
		return "path_omitted needs a file target"
	case it.PathOmitted && it.Target.FilePath != "":
		return "path_omitted item has a file_path"
	case it.Reason == ReasonPlanSizeLimit && !it.PathOmitted:
		return "plan-size-limit needs path_omitted"
	case len(it.Target.FilePath) > MaxFilePathBytes:
		return "target file_path is too long"
	case it.Target.FileSHA256 != "" && !isHex(it.Target.FileSHA256, 64):
		return "target file_sha256 is not 64 lowercase hex"
	case !isHex(it.EvidenceHash, 64):
		return "evidence_hash is not 64 lowercase hex"
	case it.ObservedAt.IsZero():
		return "observed_at is missing"
	}
	return ""
}

// targetOSValid reports whether target_os is set exactly when the item is a
// needs-approval quarantine, and then names a destination.
func targetOSValid(it Item) bool {
	needs := it.Verdict == policy.NeedsApproval.String() && it.Action == ActionQuarantine
	if !needs {
		return it.TargetOS == ""
	}
	_, ok := QuarantineDest(it.TargetOS, it.Target.FileSHA256)
	return ok
}

// reasonMatchesVerdict reports whether policy gives this verdict with this
// reason. The table lives in policy, so it cannot drift from Decide. The one
// reasons that this package owns are checked here.
func reasonMatchesVerdict(reason, verdict string) bool {
	if reason == ReasonPlanSizeLimit || reason == ReasonUnknownOS {
		return verdict == policy.Refuse.String()
	}
	want, ok := policy.VerdictFor(policy.Reason(reason))
	return ok && want.String() == verdict
}

// concernOrder is the order of the checks that policy.Concerns reports.
var concernOrder = []policy.Reason{
	policy.ReasonCriticalAsset, policy.ReasonLowConfidence, policy.ReasonSingleSource,
	policy.ReasonEvidenceInFuture, policy.ReasonStaleEvidence,
}

// concernsValid reports whether concerns is empty, or the item needs
// approval and the list holds known names with no repeat, in check order.
func concernsValid(concerns []string, verdict string) bool {
	if len(concerns) == 0 {
		return true
	}
	if verdict != policy.NeedsApproval.String() {
		return false
	}
	next := 0 // index in concernOrder where the next name may start
	for _, c := range concerns {
		i := slices.IndexFunc(concernOrder[next:], func(r policy.Reason) bool { return string(r) == c })
		if i < 0 {
			return false // unknown, repeated or out of order
		}
		next += i + 1
	}
	return true
}

// targetFits reports whether t is an exact target for action. The action and
// the target kind are already known values.
func targetFits(action string, t approval.Target) bool {
	process := t.Kind == "process" && t.PID > 0 && !t.ProcessStart.IsZero()
	file := t.Kind == "file" && t.FilePath != "" && isHex(t.FileSHA256, 64)
	switch action {
	case ActionKill:
		return process
	case ActionQuarantine:
		return file
	}
	return process || file // isolate-host
}

func validVerdict(v string) bool {
	return v == policy.Refuse.String() || v == policy.NeedsApproval.String() || v == policy.Auto.String()
}

// isHex reports whether s is exactly n lowercase hex characters.
func isHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func printable(s string, limit int) bool {
	if len(s) == 0 || len(s) > limit {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func printableLower(s string, limit int) bool {
	if len(s) == 0 || len(s) > limit {
		return false
	}
	for i := 0; i < len(s); i++ {
		if (s[i] < 'a' || s[i] > 'z') && s[i] != '-' {
			return false
		}
	}
	return true
}

// Request returns the item for requestID and the approval request that binds
// it to this plan. An unknown ID is an error.
func (s Signed) Request(requestID string) (Item, approval.Request, error) {
	for _, it := range s.Body.Items {
		if it.RequestID != requestID {
			continue
		}
		return it, approval.Request{
			RequestID: it.RequestID, PlanHash: s.Hash, Action: it.Action, AssetID: it.AssetID,
			Target: it.Target, EvidenceHash: it.EvidenceHash, PolicyHash: s.Body.PolicyHash,
			PeopleSHA256: s.Body.PeopleSHA256, InventorySHA256: s.Body.InventorySHA256,
			CustomerID: s.Body.CustomerID, CustomerSHA256: s.Body.CustomerSHA256,
		}, nil
	}
	return Item{}, approval.Request{}, errors.New("plan: no item has this request ID")
}

// CheckAsset refuses an item that the plan refused or classed other than IT.
// It also refuses unless the inventory knows the item's asset, holds it in
// scope, and classes it as IT. The responder calls it before it acts.
func CheckAsset(it Item, inv *asset.Inventory) error {
	// The plan's own decision comes first. An unverified host that claims a
	// real inventory ID has that ID here, and ByID would find an IT asset.
	switch {
	case it.AssetClass != ClassIT:
		return errors.New("plan: item is not class it")
	case it.Verdict != policy.NeedsApproval.String():
		return errors.New("plan: item verdict is not needs-approval")
	}
	a := inv.ByID(it.AssetID)
	switch {
	case !a.Known:
		return errors.New("plan: asset is not in the inventory")
	case !a.InScope:
		return errors.New("plan: asset is out of scope")
	case a.Class != asset.ClassIT:
		return errors.New("plan: asset is not IT")
	}
	return nil
}

// Proposal is the payload of a proposal entry in the action log.
type Proposal struct {
	RequestID string `json:"request_id"`
	PlanHash  string `json:"plan_hash"`
	FindingID string `json:"finding_id"`
	Verdict   string `json:"verdict"`
	Reason    string `json:"reason"`
	Action    string `json:"action"`
}

// LogProposals appends one proposal entry per item, in plan order.
func LogProposals(l *actionlog.Log, s Signed, at time.Time) error {
	for _, it := range s.Body.Items {
		p := Proposal{
			RequestID: it.RequestID, PlanHash: s.Hash, FindingID: it.FindingID,
			Verdict: it.Verdict, Reason: it.Reason, Action: it.Action,
		}
		if _, err := l.Append(actionlog.KindProposal, at, p); err != nil {
			return fmt.Errorf("plan: log proposal: %w", err)
		}
	}
	return nil
}
