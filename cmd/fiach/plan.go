package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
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
	"github.com/oit-cyber/fiach/internal/plan"
	"github.com/oit-cyber/fiach/internal/policy"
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
	fs.Int64Var(&f.maxZipBytes, "max-zip-bytes", 1<<30, "largest zip the evidence store accepts")
	if err := fs.Parse(args); err != nil {
		return f, fmt.Errorf("%w: %w", errUsage, err)
	}
	switch {
	case fs.NArg() != 0:
		return f, fmt.Errorf("%w: unexpected argument", errUsage)
	case f.evidence == "" || f.zipSHA == "" || f.assetID == "" || f.inventory == "" || f.people == "" || f.customer == "" ||
		f.key == "" || f.actionLog == "" || f.logKey == "" || f.out == "":
		return f, fmt.Errorf("%w: -evidence, -zip-sha256, -asset-id, -inventory, -people, -customer, -key, -actionlog, -logkey and -out are required", errUsage)
	case !evidence.IsSHA256Hex(f.zipSHA):
		return f, fmt.Errorf("%w: -zip-sha256 is not 64 lowercase hex characters", errUsage)
	case f.maxZipBytes <= 0:
		return f, fmt.Errorf("%w: -max-zip-bytes must be positive", errUsage)
	}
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
			return exitError, fmt.Errorf("check plan file: %w", err)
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

	invSum := sha256.Sum256(invBytes)
	raw, signed, err := plan.Build(plan.Input{
		Findings: a.Findings, Host: a.Host, Policy: triagePolicy(), Now: at, ToolVersion: version(),
		ZipSHA256: a.ZipSHA256, CollectorSHA256: collector, InventorySHA256: hex.EncodeToString(invSum[:]),
		CustomerID: chain.Customer.CustomerID, CustomerSHA256: chain.RecordSHA256,
		People: people, Rand: rand.Reader,
	}, opKey)
	if err != nil {
		return exitError, err
	}
	if err := publishPlan(f.out, raw, f.actionLog, logKey, signed, at); err != nil {
		return exitError, err
	}

	if _, err := fmt.Fprintf(stdout, "Plan: %q (%d items)\n", f.out, len(signed.Body.Items)); err != nil {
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
	if len(signed.Body.Items) == 0 {
		return exitClean, nil
	}
	return exitAttention, nil
}

// publishPlan writes the plan to out+".tmp", logs the proposals, and only
// then links the file to out (a link never replaces). A plan file therefore exists only when the
// log names it. On a log failure the tmp file is removed and the error says
// how many proposals reached the log.
func publishPlan(out string, raw []byte, logPath string, key ed25519.PrivateKey, s plan.Signed, at time.Time) (err error) {
	// Before any write, so a refused lock leaves no tmp file. The lock stops
	// respond or another plan from appending between the counts.
	unlock, err := actionlog.Lock(logPath)
	if err != nil {
		return err
	}
	defer func() {
		if uerr := unlock(); uerr != nil {
			err = errors.Join(err, fmt.Errorf("remove log lock: %w", uerr))
		}
	}()
	tmp := out + ".tmp"
	if err := writeNew(tmp, raw); err != nil {
		return err
	}
	before, beforeErr := logSeq(logPath, key)
	if err := logProposals(logPath, key, s, at); err != nil {
		after, afterErr := logSeq(logPath, key)
		count := loggedCount(before, after, errors.Join(beforeErr, afterErr), len(s.Body.Items))
		return errors.Join(
			fmt.Errorf("proposals not fully logged (%s); no plan written: %w", count, err),
			beforeErr, afterErr, os.Remove(tmp))
	}
	// Link fails when out exists, so a plan is never replaced. Rename would
	// replace it without notice.
	if err := os.Link(tmp, out); err != nil {
		return errors.Join(fmt.Errorf("proposals are logged but the plan is not published: %q was not written (%w); the request IDs in the log have no plan file; the tmp file is removed", out, err), os.Remove(tmp))
	}
	if err := os.Remove(tmp); err != nil {
		return fmt.Errorf("plan is published at %q but removing the tmp file failed: %w", out, err)
	}
	d, err := os.Open(filepath.Dir(out)) //nolint:gosec // G304: the directory of the operator's -out.
	if err != nil {
		return fmt.Errorf("sync plan directory: %w", err)
	}
	return errors.Join(d.Sync(), d.Close())
}

// logSeq is the number of entries that the log holds. Head.Seq is that
// number: the sequence starts at 1 and has no gaps, and Verify checks both.
// A log file that does not exist yet holds 0 entries. It only counts: Open is
// the check.
func logSeq(path string, key ed25519.PrivateKey) (_ uint64, err error) {
	f, err := os.Open(path) //nolint:gosec // G304: the operator's log path.
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("count log entries: %w", err)
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	h, err := actionlog.Verify(f, ed25519.PublicKey(key[ed25519.SeedSize:]), actionlog.VerifyOptions{})
	if err != nil {
		return 0, fmt.Errorf("count log entries: %w", err)
	}
	return h.Seq, nil
}

// loggedCount words how many of total proposals reached the log. It says
// "count unknown" when a read failed or the log shrank, never a wrong number.
func loggedCount(before, after uint64, readErr error, total int) string {
	if readErr != nil || after < before {
		return "count unknown"
	}
	return fmt.Sprintf("%d of %d", after-before, total)
}

func logProposals(path string, key ed25519.PrivateKey, s plan.Signed, at time.Time) (err error) {
	l, err := actionlog.Open(path, key)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, l.Close()) }()
	return plan.LogProposals(l, s, at)
}

// sameZip is a guard: OpenInput already checks the stored bytes against the
// hash, so a difference means the store or Analyse broke its contract.
func sameZip(analysed, named string) error {
	if analysed != named {
		return errors.New("the analysed zip is not the zip that -zip-sha256 names")
	}
	return nil
}
