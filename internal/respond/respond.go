// Package respond runs one approved plan item. Execute checks the signed
// plan and a second person's token, writes the intent to the signed action
// log, calls a sink, and writes the result.
//
// This package has no network code. The only sink is DryRunSink, which sends
// nothing to any host.
package respond

import (
	"context"
	"crypto/ed25519"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/oit-cyber/fiach/internal/actionlog"
	"github.com/oit-cyber/fiach/internal/approval"
	"github.com/oit-cyber/fiach/internal/asset"
	"github.com/oit-cyber/fiach/internal/envelope"
	"github.com/oit-cyber/fiach/internal/evidence"
	"github.com/oit-cyber/fiach/internal/oserr"
	"github.com/oit-cyber/fiach/internal/plan"
	"github.com/oit-cyber/fiach/internal/trust"
)

// Errors that Execute returns. Messages name a rule and never carry input bytes.
var (
	// ErrNoProposal means the action log holds no proposal for the request ID.
	ErrNoProposal = errors.New("respond: the action log has no proposal for this request")
	// ErrAlreadyUsed means the action log already holds an intent for the request ID.
	ErrAlreadyUsed = errors.New("respond: the request already has an intent in the action log")
	// ErrHashMismatch means a file given to Execute differs from the plan.
	// The message names people_sha256, inventory_sha256, customer_id or customer_sha256.
	ErrHashMismatch = errors.New("respond: file does not match the plan")
	// ErrLogLocked means another Execute holds the lock file of the log, or a
	// crash left a stale one.
	ErrLogLocked = actionlog.ErrLocked
	// ErrBadPayload means a proposal or intent entry in the log has a payload
	// that does not decode. A payload that decodes without request_id (for
	// example {}) is skipped, because it cannot match a request.
	ErrBadPayload = errors.New("respond: a proposal or intent entry has an undecodable payload")
	// ErrNoLogInit means entry 1 of the action log is not a valid init entry
	// for the customer of the plan, or the log does not exist.
	ErrNoLogInit = errors.New("respond: the action log has no init entry for this customer")
	// ErrSinkFailed means the sink returned an error. The result entry records it.
	ErrSinkFailed = errors.New("respond: the sink failed")
	// ErrNotSent is for sinks. A sink wraps it when it fails before any byte
	// left this host. Only then does the result entry record not-sent.
	ErrNotSent = errors.New("respond: the sink sent nothing")
)

// resultSinkFailed is the rule name that a failed result entry holds.
const resultSinkFailed = "sink-failed"

// Action is the one item that a sink acts on.
type Action struct {
	RequestID string
	Item      plan.Item
}

// Delivery says whether an action reached the host. A sink error alone does
// not say, because a real sink can send and then fail.
type Delivery string

// The three delivery states that a result entry records.
const (
	DeliverySent    Delivery = "sent"
	DeliveryNotSent Delivery = "not-sent"
	DeliveryUnknown Delivery = "unknown"
)

// delivery maps what a sink reported to a delivery state. The rule: a sink
// error with no proof that nothing was sent must never record not-sent.
// A sink gives that proof only by wrapping ErrNotSent. A sink that reports
// Sent together with any error contradicts itself, so the state is unknown
// and the operator checks the host.
func delivery(out Outcome, sinkErr error) Delivery {
	switch {
	case sinkErr == nil && out.Sent:
		return DeliverySent
	case sinkErr == nil:
		return DeliveryNotSent
	case errors.Is(sinkErr, ErrNotSent) && !out.Sent:
		return DeliveryNotSent
	}
	return DeliveryUnknown
}

// Outcome is what a sink did. Lines are for a person to read.
type Outcome struct {
	Sent  bool
	Lines []string
	// Head is set by Execute, not by a sink: the log head after the last
	// entry that Execute wrote. It is set on a failed run too, if Execute
	// wrote any entry.
	Head actionlog.Head
	// Delivery is set by Execute, not by a sink, and on a sink error too.
	Delivery Delivery
	// RequestID is the request ID of the plan item that Execute checked. It
	// is set by Execute, not by a sink, on every path after the intent entry.
	RequestID string
}

// Sink delivers one approved action.
type Sink interface {
	Send(ctx context.Context, a Action) (Outcome, error)
}

// DryRunSink sends nothing. It repeats the diff that a person approved.
type DryRunSink struct{}

// DryRun reports that this sink sends nothing. Execute records it in the intent.
func (DryRunSink) DryRun() bool { return true }

// Send refuses any action other than kill-process, quarantine-file and isolate-host.
func (DryRunSink) Send(_ context.Context, a Action) (Outcome, error) {
	if plan.KnownAction(a.Item.Action) {
		return Outcome{Sent: false, Lines: plan.Render(a.Item)}, nil
	}
	return Outcome{}, errors.New("respond: action kind is not supported")
}

// Intent is the payload of an intent entry.
type Intent struct {
	RequestID     string `json:"request_id"`
	PlanHash      string `json:"plan_hash"`
	TokenSHA256   string `json:"token_sha256"`
	ApproverKeyID string `json:"approver_key_id"`
	ChangeTicket  string `json:"change_ticket"`
	DryRun        bool   `json:"dry_run"`
}

// Result is the payload of a result entry. Error holds a rule name only,
// never input bytes and never text from a sink.
type Result struct {
	RequestID string   `json:"request_id"`
	Delivery  Delivery `json:"delivery"`
	Error     string   `json:"error,omitempty"`
}

// Config is everything Execute needs.
type Config struct {
	Plan, Token []byte
	People      *approval.People
	Inventory   *asset.Inventory
	// CustomerID and CustomerSHA256 come from the verified customer record.
	CustomerID, CustomerSHA256 string
	LogPath                    string
	// Checkpoint is the log head from the change ticket. The log must hold
	// it: a log cut back to before an intent would otherwise pass the scan,
	// and a used token would pass again.
	Checkpoint actionlog.Head
	LogKey     ed25519.PrivateKey
	Sink       Sink
	Now        func() time.Time
}

// Execute runs the checks in order, then writes the intent, calls the sink
// and writes the result. If the intent cannot be written, the sink is never
// called. A token that reached the intent entry is used, whatever the sink does.
//
// Execute holds the lock file LogPath+".lock" from before the log scan until
// after the log closes, so two calls cannot both pass the scan. If the lock
// exists, Execute returns ErrLogLocked and leaves the lock alone. A crash
// leaves a stale lock. The operator removes it by hand.
func Execute(ctx context.Context, cfg Config) (_ Outcome, err error) {
	if cfg.People == nil || cfg.Inventory == nil || cfg.Sink == nil {
		return Outcome{}, errors.New("respond: config lacks people, inventory or sink")
	}
	// No fallback to time.Now: a silent clock choice would hide a wiring fault
	// in a signed log. Refused before any read or write of the log.
	if cfg.Now == nil {
		return Outcome{}, errors.New("respond: Config.Now is nil")
	}
	// Without the head from the change ticket, a log cut back to before an
	// intent passes the scan. Refused before any read or write of the log.
	if cfg.Checkpoint.Seq == 0 || !evidence.IsSHA256Hex(cfg.Checkpoint.Hash) {
		return Outcome{}, errors.New("respond: no log checkpoint: give the log head from the change ticket")
	}
	// First, so that a wrong key never reads or writes the log.
	if len(cfg.LogKey) != ed25519.PrivateKeySize || !ed25519.PublicKey(cfg.LogKey[ed25519.SeedSize:]).Equal(cfg.People.LogKey()) {
		return Outcome{}, errors.New("respond: log key is not the log key of the people list")
	}
	signed, err := plan.Read(cfg.Plan, cfg.People)
	if err != nil {
		return Outcome{}, err
	}
	if signed.Body.PeopleSHA256 != cfg.People.SHA256() {
		return Outcome{}, fmt.Errorf("%w: people_sha256", ErrHashMismatch)
	}
	if signed.Body.InventorySHA256 != cfg.Inventory.SHA256() {
		return Outcome{}, fmt.Errorf("%w: inventory_sha256", ErrHashMismatch)
	}
	if signed.Body.CustomerID != cfg.CustomerID {
		return Outcome{}, fmt.Errorf("%w: customer_id", ErrHashMismatch)
	}
	if signed.Body.CustomerSHA256 != cfg.CustomerSHA256 {
		return Outcome{}, fmt.Errorf("%w: customer_sha256", ErrHashMismatch)
	}

	// One reading serves the token check and the intent. The result entry
	// takes a new reading after Send, so it never predates the send.
	stamp := cfg.Now()
	requestID, err := tokenRequestID(cfg)
	if err != nil {
		return Outcome{}, err
	}
	item, want, err := signed.Request(requestID)
	if err != nil {
		return Outcome{}, err
	}
	tok, err := approval.Verify(cfg.Token, cfg.People, want, signed.Operator, stamp)
	if err != nil {
		return Outcome{}, err
	}
	if err := plan.CheckAsset(item, cfg.Inventory); err != nil {
		return Outcome{}, err
	}
	unlock, err := actionlog.Lock(cfg.LogPath)
	if err != nil {
		return Outcome{}, err
	}
	defer func() {
		if uerr := unlock(); uerr != nil {
			err = errors.Join(err, fmt.Errorf("respond: remove lock: %w", uerr))
		}
	}()
	if err := checkLog(cfg, requestID, signed.Hash); err != nil {
		return Outcome{}, err
	}

	l, err := actionlog.Open(cfg.LogPath, cfg.LogKey)
	if err != nil {
		return Outcome{}, fmt.Errorf("respond: open action log: %w", err)
	}
	out, err := deliver(ctx, cfg, l, tok, signed, item, stamp)
	// The log must close cleanly, or the entries may not be on disk.
	if cerr := l.Close(); cerr != nil {
		err = errors.Join(err, fmt.Errorf("respond: close action log: %w", cerr))
	}
	return out, err
}

func deliver(ctx context.Context, cfg Config, l *actionlog.Log, tok approval.Token, signed plan.Signed, item plan.Item, intentAt time.Time) (Outcome, error) {
	// A sink that does not say it is a dry run is recorded as a real one.
	d, ok := cfg.Sink.(interface{ DryRun() bool })
	dry := ok && d.DryRun()
	intent := Intent{
		RequestID: item.RequestID, PlanHash: signed.Hash, TokenSHA256: tok.SHA256,
		ApproverKeyID: tok.ApproverKeyID, ChangeTicket: tok.ChangeTicket, DryRun: dry,
	}
	intentHead, err := l.Append(actionlog.KindIntent, intentAt, intent)
	if err != nil {
		return Outcome{}, fmt.Errorf("respond: write intent: %w", err)
	}
	out, sinkErr := cfg.Sink.Send(ctx, Action{RequestID: item.RequestID, Item: item})
	res := Result{RequestID: item.RequestID, Delivery: delivery(out, sinkErr)}
	if sinkErr != nil {
		res.Error = resultSinkFailed
		out = Outcome{}
	}
	out.Delivery = res.Delivery
	out.RequestID = item.RequestID
	head, appendErr := l.Append(actionlog.KindResult, cfg.Now(), res)
	// The log changed even when the run failed, and the change ticket needs
	// the head. It is the last entry that was written.
	out.Head = intentHead
	if appendErr == nil {
		out.Head = head
	}
	switch {
	case sinkErr != nil && appendErr != nil:
		return out, errors.Join(ErrSinkFailed, fmt.Errorf("respond: write result: %w", appendErr))
	case sinkErr != nil:
		return out, ErrSinkFailed
	case appendErr != nil:
		return out, fmt.Errorf("respond: write result: %w", appendErr)
	}
	return out, nil
}

// tokenRequestID reads the request ID from the token. This read is only a
// lookup key for the plan item. approval.Verify then checks the whole token
// against that item.
func tokenRequestID(cfg Config) (string, error) {
	keyOf := func(id string) (ed25519.PublicKey, bool) {
		p, ok := cfg.People.Key(id)
		return p.Public, ok
	}
	body, _, err := envelope.Open(approval.TokenDomain, cfg.Token, approval.MaxTokenBytes, keyOf)
	if err != nil {
		return "", err
	}
	var peek struct {
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal(body, &peek); err != nil {
		return "", errors.New("respond: token has no request_id")
	}
	// A signed null body decodes to an empty struct without an error.
	if peek.RequestID == "" {
		return "", errors.New("respond: token has no request_id")
	}
	return peek.RequestID, nil
}

// checkLog verifies the whole log, then requires a proposal and no intent
// for the request ID. It decodes only request_id, plan_hash and verdict from each payload.
func checkLog(cfg Config, requestID, planHash string) error {
	f, err := os.Open(cfg.LogPath)
	if errors.Is(err, os.ErrNotExist) {
		return ErrNoLogInit
	}
	if err != nil {
		return fmt.Errorf("respond: read action log %q: %w", cfg.LogPath, oserr.Inner(err))
	}
	defer f.Close() //nolint:errcheck // read-only file
	return scanLog(f, cfg.People.LogKey(), cfg.Checkpoint, cfg.CustomerID, requestID, planHash)
}

// scanLog counts a proposal only when it names this request, this plan hash
// and the needs-approval verdict. A proposal for another plan is no proposal
// for this one. An intent counts as used on request_id alone, so a replay is
// never easier than before.
func scanLog(r io.Reader, pub ed25519.PublicKey, checkpoint actionlog.Head, customerID, requestID, planHash string) error {
	var proposed, used, initOK bool
	_, err := actionlog.Verify(r, pub, actionlog.VerifyOptions{Checkpoint: checkpoint, Visit: func(e actionlog.Entry) error {
		// Entry 1 binds the log to a customer. Check it before any scan, so a
		// log made for another customer never counts a proposal.
		if e.Seq == 1 {
			if err := trust.CheckInit(e, customerID); err != nil {
				return fmt.Errorf("%w: %w", ErrNoLogInit, err)
			}
			initOK = true
			return nil
		}
		if e.Kind != actionlog.KindProposal && e.Kind != actionlog.KindIntent {
			return nil
		}
		var p struct {
			RequestID string `json:"request_id"`
			PlanHash  string `json:"plan_hash"`
			Verdict   string `json:"verdict"`
		}
		// A payload that does not decode could hide a used request, so refuse
		// by rule name, with no payload bytes. A payload that decodes without
		// request_id (for example {}) is skipped below: it cannot match a request.
		if err := json.Unmarshal(e.Payload, &p); err != nil {
			return ErrBadPayload
		}
		if p.RequestID != requestID {
			return nil
		}
		if e.Kind == actionlog.KindIntent {
			used = true
		} else if p.PlanHash == planHash && p.Verdict == "needs-approval" {
			proposed = true
		}
		return nil
	}})
	switch {
	case err != nil:
		return fmt.Errorf("respond: action log does not verify: %w", err)
	case !initOK:
		return ErrNoLogInit
	case used:
		return ErrAlreadyUsed
	case !proposed:
		return ErrNoProposal
	}
	return nil
}
