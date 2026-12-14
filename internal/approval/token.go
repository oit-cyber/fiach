package approval

import (
	"crypto/ed25519"
	"encoding/json/v2"
	"errors"
	"fmt"
	"time"

	"github.com/oit-cyber/fiach/internal/envelope"
)

// Token limits and wire constants.
const (
	// TokenDomain is the signing domain. A plan can never pass as a token.
	TokenDomain = "fiach/approval/v1/" //nolint:gosec // a domain prefix, not a credential
	// MaxTokenBytes is the size limit on a token file. One token binds one
	// plan item, so the bound must hold the longest file path that the plan
	// accepts, in its worst JSON form. It equals plan.MaxPlanBytes. The
	// approval package cannot import plan, so a test in cmd/fiach checks it.
	MaxTokenBytes = 1 << 20
	// MaxWindow is the longest time that one token stays valid.
	MaxWindow = 4 * time.Hour

	tokenFormat   = "fiach.approval.v1" //nolint:gosec // a format name, not a credential
	maxTicketSize = 64
)

// Errors that Verify and Sign return. Messages name a rule or a field and
// never carry bytes from the input.
var (
	ErrNotApprover   = errors.New("approval: signer does not hold the approver role")
	ErrSamePerson    = errors.New("approval: approver and operator are the same person")
	ErrMismatch      = errors.New("approval: token does not match the request")
	ErrOutsideWindow = errors.New("approval: outside the token window")
	// ErrSignerMismatch means the person that the lookup kept does not hold
	// the key ID that signed the token.
	ErrSignerMismatch = errors.New("approval: looked-up person is not the signer")
	// ErrBadOperator means the caller gave no operator, or one without the
	// operator role. Without it the two-person check cannot work.
	ErrBadOperator = errors.New("approval: operator is empty or lacks the operator role")
)

// Target names the one thing that an action touches.
type Target struct {
	Kind         string    `json:"kind"` // "process" or "file"
	PID          int64     `json:"pid,omitzero"`
	ProcessStart time.Time `json:"process_start,omitzero"`
	FilePath     string    `json:"file_path,omitempty"`
	FileSHA256   string    `json:"file_sha256,omitempty"`
}

// Request is the one item that an approver approves. Each hash binds the
// token to the exact plan, evidence, policy, people list and inventory.
type Request struct {
	RequestID       string `json:"request_id"`
	PlanHash        string `json:"plan_hash"`
	Action          string `json:"action"`
	AssetID         string `json:"asset_id"`
	Target          Target `json:"target"`
	EvidenceHash    string `json:"evidence_hash"`
	PolicyHash      string `json:"policy_hash"`
	PeopleSHA256    string `json:"people_sha256"`
	InventorySHA256 string `json:"inventory_sha256"`
	// CustomerID and CustomerSHA256 bind the token to one customer and to
	// the exact signed customer record.
	CustomerID     string `json:"customer_id"`
	CustomerSHA256 string `json:"customer_sha256"`
}

// Token is a verified approval.
type Token struct {
	Request
	Format        string
	ChangeTicket  string
	ApproverKeyID string
	NotBefore     time.Time
	NotAfter      time.Time
	// SHA256 is envelope.Hash of the signed body. It is not serialised.
	SHA256 string
}

// tokenBody is the signed body. Field order is the wire order.
type tokenBody struct {
	Format          string    `json:"format"`
	RequestID       string    `json:"request_id"`
	PlanHash        string    `json:"plan_hash"`
	Action          string    `json:"action"`
	AssetID         string    `json:"asset_id"`
	Target          Target    `json:"target"`
	EvidenceHash    string    `json:"evidence_hash"`
	PolicyHash      string    `json:"policy_hash"`
	PeopleSHA256    string    `json:"people_sha256"`
	InventorySHA256 string    `json:"inventory_sha256"`
	CustomerID      string    `json:"customer_id"`
	CustomerSHA256  string    `json:"customer_sha256"`
	ChangeTicket    string    `json:"change_ticket"`
	ApproverKeyID   string    `json:"approver_key_id"`
	NotBefore       time.Time `json:"not_before"`
	NotAfter        time.Time `json:"not_after"`
}

func (b tokenBody) request() Request {
	return Request{
		RequestID: b.RequestID, PlanHash: b.PlanHash, Action: b.Action,
		AssetID: b.AssetID, Target: b.Target, EvidenceHash: b.EvidenceHash,
		PolicyHash: b.PolicyHash, PeopleSHA256: b.PeopleSHA256,
		InventorySHA256: b.InventorySHA256, CustomerID: b.CustomerID,
		CustomerSHA256: b.CustomerSHA256,
	}
}

// validTicket requires 1 to 64 printable ASCII bytes.
func validTicket(s string) bool {
	if len(s) == 0 || len(s) > maxTicketSize {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// Sign writes one token for req. The window starts at notBefore and lasts d,
// which must be above zero and at most MaxWindow.
func Sign(req Request, ticket string, key ed25519.PrivateKey, notBefore time.Time, d time.Duration) ([]byte, error) {
	if d <= 0 || d > MaxWindow {
		return nil, fmt.Errorf("%w: duration must be above zero and at most %s", ErrOutsideWindow, MaxWindow)
	}
	if !validTicket(ticket) {
		return nil, errors.New("approval: change ticket must be 1 to 64 printable ASCII bytes")
	}
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("approval: private key has the wrong length")
	}
	pub := ed25519.PublicKey(key[ed25519.SeedSize:])
	notBefore = notBefore.UTC()
	body := tokenBody{
		Format: tokenFormat, RequestID: req.RequestID, PlanHash: req.PlanHash,
		Action: req.Action, AssetID: req.AssetID, Target: req.Target,
		EvidenceHash: req.EvidenceHash, PolicyHash: req.PolicyHash,
		PeopleSHA256: req.PeopleSHA256, InventorySHA256: req.InventorySHA256,
		CustomerID: req.CustomerID, CustomerSHA256: req.CustomerSHA256,
		ChangeTicket: ticket, ApproverKeyID: envelope.KeyID(pub),
		NotBefore: notBefore, NotAfter: notBefore.Add(d),
	}
	return envelope.Seal(TokenDomain, key, body)
}

// Verify checks raw against the people list, the expected request and the
// time. The operator is the person who proposed the plan. It never repairs:
// any difference is an error. The window is half open: now equal to
// not_before is valid, and now equal to not_after is refused. The operator
// must have a name and the operator role, or the result is ErrBadOperator.
// Order: frame and signature, approver role,
// second person, body form, format, window, request fields, time.
func Verify(raw []byte, people *People, want Request, operator Person, now time.Time) (Token, error) {
	return verify(raw, people.Key, want, operator, now)
}

// verify is Verify with the person lookup passed in, so that a test can give
// a lookup that answers differently on each call.
func verify(raw []byte, personOf func(keyID string) (Person, bool), want Request, operator Person, now time.Time) (Token, error) {
	if operator.Name == "" || !operator.Roles.Has(RoleOperator) {
		return Token{}, ErrBadOperator
	}
	// Open calls keyOf once, with the key ID it verifies. Keep that person
	// and check below that the person is the signer.
	var signer Person
	keyOf := func(id string) (ed25519.PublicKey, bool) {
		p, ok := personOf(id)
		signer = p
		return p.Public, ok
	}
	bodyBytes, keyID, err := envelope.Open(TokenDomain, raw, MaxTokenBytes, keyOf)
	if err != nil {
		return Token{}, err
	}
	// The kept person must be the one whose key signed the token.
	if signer.KeyID != keyID {
		return Token{}, ErrSignerMismatch
	}
	if !signer.Roles.Has(RoleApprover) {
		return Token{}, ErrNotApprover
	}
	// Names compare byte-exact. LoadPeople refuses names that differ only by case.
	if signer.Name == operator.Name {
		return Token{}, ErrSamePerson
	}

	var b tokenBody
	if err := json.Unmarshal(bodyBytes, &b, json.RejectUnknownMembers(true)); err != nil {
		return Token{}, fmt.Errorf("%w: token body does not decode", envelope.ErrMalformed)
	}
	// Open does not check the body form, so a re-marshal must equal the signed bytes.
	again, err := json.Marshal(b, json.Deterministic(true))
	if err != nil || string(again) != string(bodyBytes) {
		return Token{}, fmt.Errorf("%w: token body is not in canonical form", envelope.ErrMalformed)
	}
	if b.Format != tokenFormat {
		return Token{}, fmt.Errorf("%w: format is wrong", envelope.ErrMalformed)
	}
	if b.ApproverKeyID != keyID {
		return Token{}, fmt.Errorf("%w: approver_key_id is not the signing key", envelope.ErrMalformed)
	}
	if !validTicket(b.ChangeTicket) {
		return Token{}, fmt.Errorf("%w: change_ticket is not 1 to 64 printable ASCII bytes", envelope.ErrMalformed)
	}
	// The window is read from the signed body, so a long window is refused
	// even when a valid approver key signed it.
	if !b.NotAfter.After(b.NotBefore) || b.NotAfter.Sub(b.NotBefore) > MaxWindow {
		return Token{}, fmt.Errorf("%w: not_after minus not_before must be above zero and at most %s", ErrOutsideWindow, MaxWindow)
	}
	if field := firstDifference(want, b.request()); field != "" {
		return Token{}, fmt.Errorf("%w: %s", ErrMismatch, field)
	}
	if now.Before(b.NotBefore) {
		return Token{}, fmt.Errorf("%w: now is before not_before", ErrOutsideWindow)
	}
	if !now.Before(b.NotAfter) {
		return Token{}, fmt.Errorf("%w: now is at or after not_after", ErrOutsideWindow)
	}
	return Token{
		Request: b.request(), Format: b.Format, ChangeTicket: b.ChangeTicket,
		ApproverKeyID: b.ApproverKeyID, NotBefore: b.NotBefore, NotAfter: b.NotAfter,
		SHA256: envelope.Hash(TokenDomain, bodyBytes),
	}, nil
}

// firstDifference returns the JSON name of the first field that differs, or "".
func firstDifference(want, got Request) string {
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
