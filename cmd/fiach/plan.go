package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/oit-cyber/fiach/internal/actionlog"
	"github.com/oit-cyber/fiach/internal/assess"
	"github.com/oit-cyber/fiach/internal/evidence"
	"github.com/oit-cyber/fiach/internal/ingest/velociraptor"
	"github.com/oit-cyber/fiach/internal/oserr"
	"github.com/oit-cyber/fiach/internal/plan"
	"github.com/oit-cyber/fiach/internal/policy"
	"github.com/oit-cyber/fiach/internal/trust"
)

// triagePolicy is the policy of a plan: dry-run, no stop, and no automatic
// action. With no confidence minimum and a window limit of 0, nothing is
// Auto, so every item needs a signed approval or is refused.
func triagePolicy() policy.Policy {
	return policy.Policy{MaxEvidenceAge: 24 * time.Hour, WindowLimit: 0}
}

type planFlags struct {
	evidence, zipSHA, assetID, inventory string
	people, customer, key, actionLog     string
	logKey, out                          string
	maxZipBytes                          int64
	// checkpoint is the log head from the change ticket.
	checkpoint actionlog.Head
}

func parsePlanFlags(args []string, stderr io.Writer) (planFlags, error) {
	var f planFlags
	fs := flag.NewFlagSet("fiach plan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&f.evidence, "evidence", "", "evidence store directory")
	fs.StringVar(&f.zipSHA, "zip-sha256", "", "SHA-256 of the stored collection zip, lowercase hex")
	fs.StringVar(&f.assetID, "asset-id", "", "inventory asset_id of the host the zip came from")
	fs.StringVar(&f.inventory, "inventory", "", "inventory CSV (version 2)")
	fs.StringVar(&f.people, "people", "", "people list")
	fs.StringVar(&f.customer, "customer", "", "customer record (its .sig file sits beside it)")
	fs.StringVar(&f.key, "key", "", "operator key file")
	fs.StringVar(&f.actionLog, "actionlog", "", "action log file")
	fs.StringVar(&f.logKey, "logkey", "", "action log key file")
	fs.StringVar(&f.out, "out", "", "plan file to create")
	var head string
	fs.StringVar(&head, "head", "", "log head N:HASH from the change ticket; the log must hold it")
	fs.Int64Var(&f.maxZipBytes, "max-zip-bytes", 1<<30, "largest zip the evidence store accepts")
	if err := fs.Parse(args); err != nil {
		return f, fmt.Errorf("%w: %w", errUsage, err)
	}
	switch {
	case fs.NArg() != 0:
		return f, fmt.Errorf("%w: unexpected argument", errUsage)
	case f.evidence == "" || f.zipSHA == "" || f.assetID == "" || f.inventory == "" || f.people == "" || f.customer == "" ||
		f.key == "" || f.actionLog == "" || f.logKey == "" || f.out == "" || head == "":
		return f, fmt.Errorf("%w: -evidence, -zip-sha256, -asset-id, -inventory, -people, -customer, -key, -actionlog, -logkey, -out and -head are required", errUsage)
	case !evidence.IsSHA256Hex(f.zipSHA):
		return f, fmt.Errorf("%w: -zip-sha256 is not 64 lowercase hex characters", errUsage)
	case f.maxZipBytes <= 0:
		return f, fmt.Errorf("%w: -max-zip-bytes must be positive", errUsage)
	}
	cp, err := parseHead(head)
	if err != nil {
		return f, err
	}
	f.checkpoint = cp
	return f, nil
}

// runPlan assesses a stored collection again, signs a plan with the operator
// key, writes it, and logs one proposal per item. It returns exitAttention
// when the plan has items.
func runPlan(args []string, stdout, stderr io.Writer, now func() time.Time) (int, error) {
	f, err := parsePlanFlags(args, stderr)
	if err != nil {
		return exitUsage, err
	}
	// The trust chain comes first: nothing else is read or written until
	// the release key, the customer record and the people list all verify.
	chain, err := loadChain(f.people, f.customer)
	if err != nil {
		return exitError, err
	}
	people := chain.People
	opKey, err := actionlog.LoadKey(f.key)
	if err != nil {
		return exitError, err
	}
	logKey, err := actionlog.LoadKey(f.logKey)
	if err != nil {
		return exitError, err
	}
	// Checked first so the message names the real fault: the operator key
	// cannot also be a person in a list that binds it as the log key.
	if bytes.Equal(opKey.Seed(), logKey.Seed()) {
		return exitError, errors.New("the operator key and the log key hold the same seed")
	}
	if !bytes.Equal(logKey[ed25519.SeedSize:], people.LogKey()) {
		return exitError, errors.New("the log key is not the log_key of the people list")
	}
	// Refuse before the work, so an existing plan is never replaced.
	tmp := f.out + ".tmp"
	for _, p := range []string{f.out, tmp} {
		if _, err := os.Lstat(p); err == nil {
			if p == tmp {
				return exitError, fmt.Errorf("%q exists: an earlier run may have logged proposals for it; check the action log and remove this file by hand", p)
			}
			return exitError, fmt.Errorf("%q exists: choose a new -out file", p)
		} else if !errors.Is(err, os.ErrNotExist) {
			return exitError, fmt.Errorf("check plan file %q: %w", p, oserr.Inner(err))
		}
	}

	invBytes, err := readInventory(f.inventory)
	if err != nil {
		return exitError, err
	}
	inv, err := parseInventory(invBytes, "plan", stderr)
	if err != nil {
		return exitError, err
	}
	store, err := evidence.Open(f.evidence, f.maxZipBytes)
	if err != nil {
		return exitError, err
	}
	// Both folders take a hard link before the log lock and any write. The
	// plan is linked into the folder of -out, so that folder is probed too.
	if err := requireHardLinks(f.evidence); err != nil {
		return exitError, err
	}
	if err := requireHardLinks(filepath.Dir(f.out)); err != nil {
		return exitError, err
	}
	collector, err := store.Collector(f.zipSHA)
	if err != nil {
		return exitError, fmt.Errorf("collector record: %w", err)
	}
	zf, err := store.OpenInput(f.zipSHA)
	if err != nil {
		return exitError, err
	}
	at := now().UTC()
	a, runErr := assess.Analyse(zf, assess.Config{
		Store: store, Inventory: inv, AssetID: f.assetID, CollectorSHA256: collector,
		Limits: velociraptor.DefaultCollectionLimits, Now: at, ToolVersion: version(),
	})
	if err := errors.Join(runErr, zf.Close()); err != nil {
		return exitError, err
	}
	if err := sameZip(a.ZipSHA256, f.zipSHA); err != nil {
		return exitError, err
	}

	raw, signed, err := plan.Build(plan.Input{
		Findings: a.Findings, Host: a.Host, Policy: triagePolicy(), Now: at, ToolVersion: version(),
		ZipSHA256: a.ZipSHA256, CollectorSHA256: collector, InventorySHA256: inv.SHA256(),
		CustomerID: chain.Customer.CustomerID, CustomerSHA256: chain.RecordSHA256,
		People: people, Rand: rand.Reader,
	}, opKey)
	if err != nil {
		return exitError, err
	}
	head, err := publishPlan(f.out, raw, f.actionLog, f.checkpoint, logKey, chain, signed, at)
	if err != nil {
		// Proposals may be in the log even when the run failed. Print the
		// head first, so the operator can record it.
		if head.Seq != 0 {
			err = errors.Join(err, printHead(stdout, head))
		}
		return exitError, err
	}

	// The operator gives the plan hash to the approver by another route;
	// approve prints the same value, so a changed plan shows.
	if _, err := fmt.Fprintf(stdout, "Plan: %q (%d items)\nPlan hash: %s\nPolicy hash: %s\n", f.out, len(signed.Body.Items), signed.Hash, signed.Body.PolicyHash); err != nil {
		return exitError, fmt.Errorf("write result: %w", err)
	}
	for _, it := range signed.Body.Items {
		if _, err := fmt.Fprintf(stdout, "%s %s\n", it.RequestID, it.Verdict); err != nil {
			return exitError, fmt.Errorf("write result: %w", err)
		}
		for _, line := range plan.Render(it) {
			if _, err := fmt.Fprintf(stdout, "  %s\n", line); err != nil {
				return exitError, fmt.Errorf("write result: %w", err)
			}
		}
	}
	if err := printHead(stdout, head); err != nil {
		return exitError, err
	}
	if len(signed.Body.Items) == 0 {
		return exitClean, nil
	}
	return exitAttention, nil
}

// publishPlan writes the plan to out+".tmp", logs the proposals, and only
// then links the file to out (a link never replaces). A plan file therefore exists only when the
// log names it. On a log failure the tmp file is removed and the error says
// how many proposals reached the log. It returns the log head after the last
// proposal. On an error after the proposals are logged, it returns that head
// too. It never writes an init entry: the log must exist and start with
// the init entry for the customer.
// checkpoint is the head from the change ticket: the log must hold it, so a
// log cut back or replaced since the ticket is refused before any write.
func publishPlan(out string, raw []byte, logPath string, checkpoint actionlog.Head, key ed25519.PrivateKey, chain trust.Chain, s plan.Signed, at time.Time) (_ actionlog.Head, err error) {
	// Before any write, so a refused lock leaves no tmp file. The lock stops
	// respond or another plan from appending between the counts.
	unlock, err := lockLog(logPath)
	if err != nil {
		return actionlog.Head{}, err
	}
	published := false
	defer func() {
		uerr := unlock()
		if uerr == nil {
			return
		}
		lock := actionlog.LockPath(logPath)
		if published {
			err = errors.Join(err, fmt.Errorf("plan is published at %q %s, but the log lock was not removed: remove %q before the next plan or respond: %w",
				out, loggedState(len(s.Body.Items)), lock, oserr.Inner(uerr)))
			return
		}
		err = errors.Join(err, fmt.Errorf("the log lock was not removed: remove %q before the next plan or respond: %w", lock, oserr.Inner(uerr)))
	}()
	// The existence check sits under the lock and before Open, because Open
	// creates a missing log.
	before, err := logHead(logPath, key, chain.Customer.CustomerID, checkpoint)
	if err != nil {
		return actionlog.Head{}, err
	}
	tmp := out + ".tmp"
	if err := writeNew(tmp, raw); err != nil {
		return actionlog.Head{}, fmt.Errorf("write tmp file %q: %w", tmp, oserr.Inner(err))
	}
	if err := logProposals(logPath, key, s, at); err != nil {
		after, afterErr := logHead(logPath, key, chain.Customer.CustomerID, checkpoint)
		count := loggedCount(before.Seq, after.Seq, afterErr, len(s.Body.Items))
		// The log changed, so the caller needs the head to record it.
		var changed actionlog.Head
		if afterErr == nil && after.Seq > before.Seq {
			changed = after
		}
		return changed, errors.Join(
			fmt.Errorf("proposals not fully logged (%s); no plan written: %w", count, err),
			afterErr, removeTmp(tmp))
	}
	head, err := logHead(logPath, key, chain.Customer.CustomerID, checkpoint)
	if err != nil {
		return actionlog.Head{}, errors.Join(fmt.Errorf("%s but the log does not verify afterwards; no plan written: %w", loggedClause(len(s.Body.Items)), err), removeTmp(tmp))
	}
	// Link fails when out exists, so a plan is never replaced. Rename would
	// replace it without notice.
	if err := os.Link(tmp, out); err != nil {
		rerr := removeTmp(tmp)
		tmpState := "the tmp file is removed"
		if rerr != nil {
			tmpState = "the tmp file is not removed"
		}
		return head, errors.Join(fmt.Errorf("%s but the plan is not published: %q was not written (%w); %s; %s", loggedClause(len(s.Body.Items)), out, oserr.Inner(err), noPlanFileText(len(s.Body.Items)), tmpState), rerr)
	}
	published = true
	state := loggedState(len(s.Body.Items))
	if err := removeTmp(tmp); err != nil {
		return head, fmt.Errorf("plan is published at %q %s, but %w", out, state, err)
	}
	dir := filepath.Dir(out)
	if err := syncDir(dir); err != nil {
		return head, fmt.Errorf("plan is published at %q %s, but the folder sync failed for %q: %w", out, state, dir, oserr.Inner(err))
	}
	return head, nil
}

// loggedState says what the log holds, for a message after the plan exists.
// A plan with no items logs no proposal, so the text must not claim one.
func loggedState(items int) string {
	if items == 0 {
		return "and the plan has no items, so no proposal was logged"
	}
	return "and the proposals are logged"
}

// loggedClause starts a message about a plan that is not published.
func loggedClause(items int) string {
	if items == 0 {
		return "no proposals were logged (the plan has no items)"
	}
	return "proposals are logged"
}

func noPlanFileText(items int) string {
	if items == 0 {
		return "this plan was not written and the log holds no request ID for it"
	}
	return "this plan was not written and the request IDs in the log have no plan file from this run"
}

// syncDir flushes a folder, so the new plan name survives a crash. Only tests
// replace it.
var syncDir = func(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // G304: the directory of the operator's -out.
	if err != nil {
		return fmt.Errorf("sync plan directory %q: %w", dir, oserr.Inner(err))
	}
	return errors.Join(oserr.Inner(d.Sync()), oserr.Inner(d.Close()))
}

// removeFile removes the tmp plan file. Only tests replace it: no test can
// make the removal fail after the link, because the link needs the same
// folder rights as the removal.
var removeFile = os.Remove

// removeTmp removes the tmp plan file. It names the file with %q and drops
// the raw path from the file system error.
func removeTmp(tmp string) error {
	if err := removeFile(tmp); err != nil {
		return fmt.Errorf("removing the tmp file %q failed: %w", tmp, oserr.Inner(err))
	}
	return nil
}

// lockLog takes the log lock. Only tests replace it.
var lockLog = actionlog.Lock

// logHead verifies the log that plan appends to and returns its head. The
// log must exist and start with the init entry for the customer: plan never
// makes a log and never writes an init entry. Head.Seq is the number of
// entries, because the sequence starts at 1 and has no gaps.
func logHead(path string, key ed25519.PrivateKey, customerID string, checkpoint actionlog.Head) (_ actionlog.Head, err error) {
	f, err := os.Open(path) //nolint:gosec // G304: the operator's log path.
	if errors.Is(err, os.ErrNotExist) {
		return actionlog.Head{}, fmt.Errorf("the action log %q does not exist: copy the customer's existing log into the case folder; run fiach log init only for a new customer, because a new log starts a new head chain", path)
	}
	if err != nil {
		return actionlog.Head{}, fmt.Errorf("open action log %q: %w", path, oserr.Inner(err))
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	r := &countingReader{r: f}
	h, err := actionlog.Verify(r, ed25519.PublicKey(key[ed25519.SeedSize:]), actionlog.VerifyOptions{Checkpoint: checkpoint, Visit: func(e actionlog.Entry) error {
		if e.Seq != 1 {
			return nil
		}
		return trust.CheckInit(e, customerID)
	}})
	// An empty log holds no checkpoint either; name the plainer fault. Only
	// zero bytes means empty: a wrong hash at seq 1 also leaves h at zero.
	empty := r.n == 0
	if err != nil && (!empty || !errors.Is(err, actionlog.ErrCheckpointMissing)) {
		return actionlog.Head{}, fmt.Errorf("action log does not verify: %w", err)
	}
	if empty || h.Seq == 0 {
		return actionlog.Head{}, fmt.Errorf("action log does not verify: %w: the log has no entry", trust.ErrLogInit)
	}
	return h, nil
}

// countingReader counts the bytes read through it.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// loggedCount words how many of total proposals reached the log. It says
// "count unknown" when a read failed or the log shrank, never a wrong number.
func loggedCount(before, after uint64, readErr error, total int) string {
	if readErr != nil || after < before {
		return "count unknown"
	}
	return fmt.Sprintf("%d of %d", after-before, total)
}

// appendProposals appends the proposals to the open log. Only tests replace
// it, to fail after some entries reached the log.
var appendProposals = plan.LogProposals

func logProposals(path string, key ed25519.PrivateKey, s plan.Signed, at time.Time) (err error) {
	l, err := actionlog.Open(path, key)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, l.Close()) }()
	return appendProposals(l, s, at)
}

// sameZip is a guard: OpenInput already checks the stored bytes against the
// hash, so a difference means the store or Analyse broke its contract.
func sameZip(analysed, named string) error {
	if analysed != named {
		return errors.New("the analysed zip is not the zip that -zip-sha256 names")
	}
	return nil
}
