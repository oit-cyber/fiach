package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/oit-cyber/fiach/internal/actionlog"
	"github.com/oit-cyber/fiach/internal/approval"
	"github.com/oit-cyber/fiach/internal/oserr"
	"github.com/oit-cyber/fiach/internal/plan"
)

type approveFlags struct {
	plan, key, people, customer, inventory, request, ticket, out string
	window                                                       time.Duration
	show                                                         bool
}

func parseApproveFlags(args []string, stderr io.Writer) (approveFlags, error) {
	var f approveFlags
	fs := flag.NewFlagSet("fiach approve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&f.plan, "plan", "", "plan file")
	fs.StringVar(&f.key, "key", "", "approver key file")
	fs.StringVar(&f.people, "people", "", "people list")
	fs.StringVar(&f.customer, "customer", "", "customer record (its .sig file sits beside it)")
	fs.StringVar(&f.inventory, "inventory", "", "inventory CSV (version 2); INV.sig must sit beside it")
	fs.StringVar(&f.request, "request", "", "request ID of the plan item to approve")
	fs.StringVar(&f.ticket, "ticket", "", "change ticket of the site change control")
	fs.StringVar(&f.out, "out", "", "token file to create")
	fs.DurationVar(&f.window, "for", time.Hour, "how long the token is valid, at most 4h")
	fs.BoolVar(&f.show, "show", false, "print the item and the file hashes, sign nothing")
	if err := fs.Parse(args); err != nil {
		return f, fmt.Errorf("%w: %w", errUsage, err)
	}
	set := map[string]bool{}
	fs.Visit(func(fl *flag.Flag) { set[fl.Name] = true })
	switch {
	case fs.NArg() != 0:
		return f, fmt.Errorf("%w: unexpected argument", errUsage)
	case f.show && (set["key"] || set["out"] || set["ticket"] || set["for"]):
		return f, fmt.Errorf("%w: -show takes no -key, -out, -ticket or -for", errUsage)
	case f.show:
		if f.plan == "" || f.people == "" || f.customer == "" || f.inventory == "" || f.request == "" {
			return f, fmt.Errorf("%w: -show needs -plan, -people, -customer, -inventory and -request", errUsage)
		}
		return f, nil
	case f.plan == "" || f.key == "" || f.people == "" || f.customer == "" || f.inventory == "" || f.request == "" || f.ticket == "" || f.out == "":
		return f, fmt.Errorf("%w: -plan, -key, -people, -customer, -inventory, -request, -ticket and -out are required", errUsage)
	case f.window <= 0 || f.window > approval.MaxWindow:
		return f, fmt.Errorf("%w: -for must be above zero and at most %s", errUsage, approval.MaxWindow)
	}
	return f, nil
}

// runApprove lets a second person read one plan item and sign a token for
// it. It prints what the approver signs for before it signs. With -show it
// prints and stops: no key is read and nothing is written. It never opens
// the action log: the token is a file, and respond is the only writer.
func runApprove(args []string, stdout, stderr io.Writer, now func() time.Time) (int, error) {
	f, err := parseApproveFlags(args, stderr)
	if err != nil {
		return exitUsage, err
	}
	// The trust chain comes first, before any key or file is read.
	chain, err := loadChain(f.people, f.customer)
	if err != nil {
		return exitError, err
	}
	people := chain.People
	var key ed25519.PrivateKey
	if !f.show {
		if key, err = actionlog.LoadKey(f.key); err != nil {
			return exitError, err
		}
	}
	raw, err := readLimited(f.plan, plan.MaxPlanBytes, "plan")
	if err != nil {
		return exitError, err
	}
	s, err := plan.Read(raw, people)
	if err != nil {
		return exitError, err
	}
	inv, err := loadSignedInventory(f.inventory, chain.Customer)
	if err != nil {
		return exitError, err
	}
	invSHA := inv.SHA256()
	// The approver reads the files they are given, so a plan that was made
	// against other files is refused before anything is shown as approvable.
	if s.Body.PeopleSHA256 != people.SHA256() {
		return exitError, fmt.Errorf("the plan was made for another people list: people_sha256 differs: plan %s, file %s", s.Body.PeopleSHA256, people.SHA256())
	}
	if s.Body.InventorySHA256 != invSHA {
		return exitError, fmt.Errorf("the plan was made for another inventory: inventory_sha256 differs: plan %s, file %s", s.Body.InventorySHA256, invSHA)
	}
	if s.Body.CustomerID != chain.Customer.CustomerID {
		return exitError, errors.New("the plan was made for another customer: customer_id differs")
	}
	if s.Body.CustomerSHA256 != chain.RecordSHA256 {
		return exitError, fmt.Errorf("the plan was made for another customer record: customer_sha256 differs: plan %s, file %s", s.Body.CustomerSHA256, chain.RecordSHA256)
	}
	item, req, err := s.Request(f.request)
	if err != nil {
		return exitError, err
	}
	register, err := plan.RegisterCheck(item, inv)
	if err != nil {
		return exitError, fmt.Errorf("refused: %w", err)
	}

	if err := writeCheckedHashes(stdout, people.SHA256(), invSHA, item.RequestID); err != nil {
		return exitError, err
	}
	if err := writef(stdout, "Customer: %q (%s)\n", chain.Customer.CustomerName, chain.Customer.CustomerID); err != nil {
		return exitError, err
	}
	// The token binds these three, so the approver sees them before the
	// diff. Read checks the policy and evidence hashes as 64 lowercase hex and
	// computes the plan hash, so none needs an escape.
	if err := writef(stdout, "Plan hash: %s\nPolicy hash: %s\nEvidence SHA-256: %s\n", req.PlanHash, req.PolicyHash, req.EvidenceHash); err != nil {
		return exitError, err
	}
	for _, line := range plan.Render(item) {
		if err := writef(stdout, "  %s\n", line); err != nil {
			return exitError, err
		}
	}
	// The approver checks the target against the asset register last, after
	// reading what the action does.
	for _, line := range register {
		if err := writef(stdout, "%s\n", line); err != nil {
			return exitError, err
		}
	}

	if f.show {
		return exitClean, nil
	}
	at := now().UTC()
	token, err := approval.Sign(req, f.ticket, key, at, f.window)
	if err != nil {
		return exitError, err
	}
	// Check the token as respond will, so that a wrong key or the operator's
	// own second key fails here and not at the change window.
	if _, err := approval.Verify(token, people, req, s.Operator, at); err != nil {
		return exitError, err
	}
	if err := writeNew(f.out, token); err != nil {
		return exitError, err
	}
	if err := writef(stdout, "Token: %q (valid for %s)\n", f.out, f.window); err != nil {
		return exitError, err
	}
	return exitClean, nil
}

// writeCheckedHashes prints the three lines that let an operator match a run
// to the files it checked. approve and respond both print them.
func writeCheckedHashes(w io.Writer, peopleSHA, inventorySHA, requestID string) error {
	return writef(w, "People list SHA-256: %s\nInventory SHA-256: %s\nRequest: %s\n", peopleSHA, inventorySHA, requestID)
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func writef(w io.Writer, format string, a ...any) error {
	if _, err := fmt.Fprintf(w, format, a...); err != nil {
		return fmt.Errorf("write result: %w", err)
	}
	return nil
}

// readLimited reads a file once, up to limit bytes. A larger file is refused,
// never cut.
func readLimited(path string, limit int64, what string) (_ []byte, err error) {
	f, err := os.Open(path) //nolint:gosec // G304: the operator names the file.
	if err != nil {
		return nil, fmt.Errorf("read %s %q: %w", what, path, oserr.Inner(err))
	}
	defer func() { err = errors.Join(err, oserr.Inner(f.Close())) }()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %s %q: %w", what, path, oserr.Inner(err))
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s exceeds %d bytes", what, limit)
	}
	return data, nil
}
