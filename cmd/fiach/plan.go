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
	"time"

	"github.com/oit-cyber/fiach/internal/actionlog"
	"github.com/oit-cyber/fiach/internal/approval"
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
	people, key, actionLog, logKey, out  string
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
	fs.StringVar(&f.key, "key", "", "operator key file")
	fs.StringVar(&f.actionLog, "actionlog", "", "action log file")
	fs.StringVar(&f.logKey, "logkey", "", "action log key file")
	fs.StringVar(&f.out, "out", "", "plan file to create")
	if err := fs.Parse(args); err != nil {
		return f, fmt.Errorf("%w: %w", errUsage, err)
	}
	switch {
	case fs.NArg() != 0:
		return f, fmt.Errorf("%w: unexpected argument", errUsage)
	case f.evidence == "" || f.zipSHA == "" || f.assetID == "" || f.inventory == "" || f.people == "" ||
		f.key == "" || f.actionLog == "" || f.logKey == "" || f.out == "":
		return f, fmt.Errorf("%w: -evidence, -zip-sha256, -asset-id, -inventory, -people, -key, -actionlog, -logkey and -out are required", errUsage)
	case !evidence.IsSHA256Hex(f.zipSHA):
		return f, fmt.Errorf("%w: -zip-sha256 is not 64 lowercase hex characters", errUsage)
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
	people, err := loadPeople(f.people)
	if err != nil {
		return exitError, err
	}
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
	// Refuse before the work, so an existing plan is never replaced. The
	// O_EXCL create below still guards a plan that appears later.
	if _, err := os.Lstat(f.out); err == nil {
		return exitError, fmt.Errorf("%q exists: choose a new -out file", f.out)
	} else if !errors.Is(err, os.ErrNotExist) {
		return exitError, fmt.Errorf("check plan file: %w", err)
	}

	invBytes, err := os.ReadFile(f.inventory) //nolint:gosec // G304: the operator names the inventory.
	if err != nil {
		return exitError, fmt.Errorf("read inventory: %w", err)
	}
	inv, err := loadInventory(f.inventory, stderr)
	if err != nil {
		return exitError, err
	}
	store, err := evidence.Open(f.evidence, 1<<30)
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
	if a.ZipSHA256 != f.zipSHA {
		return exitError, errors.New("the analysed zip is not the zip that -zip-sha256 names")
	}

	invSum := sha256.Sum256(invBytes)
	raw, signed, err := plan.Build(plan.Input{
		Findings: a.Findings, Host: a.Host, Policy: triagePolicy(), Now: at, ToolVersion: version(),
		ZipSHA256: a.ZipSHA256, CollectorSHA256: collector, InventorySHA256: hex.EncodeToString(invSum[:]),
		People: people, Rand: rand.Reader,
	}, opKey)
	if err != nil {
		return exitError, err
	}
	if err := writeNew(f.out, raw); err != nil {
		return exitError, err
	}
	if err := logProposals(f.actionLog, logKey, signed, at); err != nil {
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

func logProposals(path string, key ed25519.PrivateKey, s plan.Signed, at time.Time) (err error) {
	l, err := actionlog.Open(path, key)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, l.Close()) }()
	return plan.LogProposals(l, s, at)
}

func loadPeople(path string) (*approval.People, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the operator names the people list.
	if err != nil {
		return nil, fmt.Errorf("open people list: %w", err)
	}
	p, loadErr := approval.LoadPeople(f)
	if err := errors.Join(loadErr, f.Close()); err != nil {
		return nil, err
	}
	return p, nil
}
