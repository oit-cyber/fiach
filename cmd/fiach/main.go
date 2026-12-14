// Command fiach is the Fiach triage kit. It makes no network calls.
//
//	fiach assess -zip C -asset-id A -inventory I -evidence S -out O (-collector B | -collector-sha256 H) [-max-zip-bytes N]
//	fiach keygen -out K (-person NAME -roles R | -log | -custodian)
//	fiach keygen -store K
//	fiach cve build -cvelist DIR -out FILE -commit HASH -date DATE
//	fiach customer make -id ID -name NAME -custodian-key HEX -out R
//	fiach people init -customer R -log-key HEX -out L
//	fiach people add -people L -key-id ID -person NAME -roles R -public-key HEX
//	fiach people sign -people L -customer R -key K
//	fiach inventory sign -inventory I -customer R -key K
//	fiach log init -actionlog G -logkey J -people L -customer R
//	fiach log verify -actionlog G -people L -customer R [-head N:HASH]
//	fiach plan -evidence S -zip-sha256 H -asset-id A -inventory I -people L -customer R -key K -actionlog G -logkey J -out P [-max-zip-bytes N]
//	fiach approve -plan P -key K -people L -customer R -inventory I -request R -ticket T [-for D] -out O
//	fiach approve -show -plan P -people L -customer R -inventory I -request R
//	fiach respond -plan P -approval T -people L -customer R -inventory I -actionlog G -logkey J
//	fiach graph load -people L -customer R -storekey K -store D -inventory I -zones Z -conduits C -evidence S -collections F [-cve B -cve-sig G [-aliases A]] [-max-zip-bytes N]
//	fiach graph paths -people L -customer R -storekey K -store D -query reach-ot|blast|credential|conduit|vuln [-hops N] [-max N] -out FILE
//
// assess is read-only: it stores the collection zip in the evidence store at
// S, checks it, and writes report.json and report.md to O. It never replaces
// an existing report.
//
// keygen makes an Ed25519 key in file K (mode 0600, never replaced) and
// prints the people-list line for it. With -custodian it makes the custodian
// key and prints custodian_key,HEX,KEYID for the customer record. keygen
// -store makes the 32-byte graph store key (64 hex characters, mode 0600,
// never replaced) and prints nothing.
//
// cve build runs on the release machine. It writes the gzip CVE bundle of the
// cvelistV5 checkout DIR to FILE (never replaced, removed on any error). The
// caller gives the commit and its UTC date: the command runs no other program.
//
// customer make writes the unsigned customer record to R (never replaced).
// The release holder signs it with ssh-keygen -Y sign, which makes R.sig.
//
// people init starts a people list L for a customer. people add checks one
// more row with the people list loader and then replaces L, and it refuses
// when L.sig exists. people sign writes L.sig with the custodian key. init
// and sign need R.sig and check it with the built-in release key.
//
// log init starts the action log G. It needs the trust chain, refuses a log
// that exists, refuses a log key that is not the log_key of the people list,
// and writes the init entry, which binds the log to the customer and the
// people list SHA-256. log verify checks every entry of G with that log key,
// checks that entry 1 is an init for the customer, prints the count of each
// kind and the head line, and exits 1 if the log does not verify. With -head
// N:HASH (a head line that a person kept), it also exits 1 unless entry N has
// that hash, so a cut or rewritten log is caught. A bad -head is a usage error.
// log init, log verify, plan and respond print the head as "Log head: N HASH".
//
// plan assesses a stored collection again, writes an operator-signed plan to
// P (never replaced) and logs one proposal per item. It sends nothing. It
// refuses a log G that is missing or whose entry 1 is not an init for the
// customer, and it never writes an init entry.
// plan, approve and respond need -customer R. Each loads the whole trust
// chain first: the release key, R and R.sig, then the people list and its
// .sig. The plan, the token and respond bind the customer ID and the SHA-256
// of R, so a file for one customer never runs for another.
//
// approve lets a second person read one plan item and sign a token for it
// with their own key (-for sets the window, 1h by default, 4h at most). It
// prints the people list SHA-256, the inventory SHA-256, the customer and
// the item, then
// writes the token to O (never replaced). It never opens the action log.
// With -show, approve needs no key, ticket or output: it prints the same
// lines, writes nothing and exits 0, so a person can read before signing.
// On a hash mismatch it prints the plan value and the file value.
//
// respond checks the plan and the token, then runs the approved item through
// the dry-run sink. The sink changes nothing on any host. respond logs an
// intent and a result, and it refuses a request that already has an intent.
//
// Exit status: 0 for a complete collection with no findings (plan: no items),
// 3 when a person must read the report or the plan (findings, items, or an
// incomplete collection), 1 for an error and 2 for a usage error. An
// incomplete collection is never 0. approve and respond return 0 on success.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"time"

	"github.com/oit-cyber/fiach/internal/assess"
	"github.com/oit-cyber/fiach/internal/asset"
	"github.com/oit-cyber/fiach/internal/evidence"
	"github.com/oit-cyber/fiach/internal/ingest/velociraptor"
	"github.com/oit-cyber/fiach/internal/oserr"
	"github.com/oit-cyber/fiach/internal/report"
)

const (
	exitClean     = 0
	exitError     = 1
	exitUsage     = 2
	exitAttention = 3
)

// errUsage marks a command line that is wrong, as opposed to a run that
// failed.
var errUsage = errors.New("usage")

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, time.Now)) }

const usageText = `usage:
  fiach assess -zip C -asset-id A -inventory I -evidence S -out O (-collector B | -collector-sha256 H) [-max-zip-bytes N]
  fiach keygen -out K (-person NAME -roles R | -log | -custodian)
  fiach keygen -store K
  fiach cve build -cvelist DIR -out FILE -commit HASH -date DATE
  fiach customer make -id ID -name NAME -custodian-key HEX -out R
  fiach people init -customer R -log-key HEX -out L
  fiach people add -people L -key-id ID -person NAME -roles R -public-key HEX
  fiach people sign -people L -customer R -key K
  fiach inventory sign -inventory I -customer R -key K
  fiach log init -actionlog G -logkey J -people L -customer R
  fiach log verify -actionlog G -people L -customer R [-head N:HASH]
  fiach plan -evidence S -zip-sha256 H -asset-id A -inventory I -people L -customer R -key K -actionlog G -logkey J -out P [-max-zip-bytes N]
  fiach approve -plan P -key K -people L -customer R -inventory I -request R -ticket T [-for D] -out O
  fiach approve -show -plan P -people L -customer R -inventory I -request R
  fiach respond -plan P -approval T -people L -customer R -inventory I -actionlog G -logkey J
  fiach graph load -people L -customer R -storekey K -store D -inventory I -zones Z -conduits C -evidence S -collections F [-cve B -cve-sig G [-aliases A]] [-max-zip-bytes N]
  fiach graph paths -people L -customer R -storekey K -store D -query reach-ot|blast|credential|conduit|vuln [-hops N] [-max N] -out FILE
`

func run(args []string, stdout, stderr io.Writer, now func() time.Time) int {
	if len(args) == 0 {
		return say(stderr, exitUsage, "%s", usageText)
	}
	name, rest := args[0], args[1:]
	var code int
	var err error
	switch name {
	case "assess":
		var r report.Report
		r, err = runAssess(rest, stdout, stderr, now)
		code = exitCode(r)
	case "keygen":
		code, err = runKeygen(rest, stdout, stderr)
	case "cve":
		code, err = runCVE(rest, stdout, stderr)
	case "customer":
		code, err = runCustomer(rest, stdout, stderr, now)
	case "people":
		code, err = runPeople(rest, stdout, stderr, now)
	case "inventory":
		code, err = runInventory(rest, stdout, stderr, now)
	case "log":
		code, err = runLog(rest, stdout, stderr, now)
	case "plan":
		code, err = runPlan(rest, stdout, stderr, now)
	case "approve":
		code, err = runApprove(rest, stdout, stderr, now)
	case "respond":
		code, err = runRespond(rest, stdout, stderr, now)
	case "graph":
		code, err = runGraph(rest, stdout, stderr, now)
	default:
		return say(stderr, exitUsage, "%s", usageText)
	}
	switch {
	case errors.Is(err, errUsage):
		return say(stderr, exitUsage, "fiach %s: %v\n", name, err)
	case err != nil:
		return say(stderr, exitError, "fiach %s: %v\n", name, err)
	}
	return code
}

// say writes a message to stderr and returns code. If stderr fails, the
// exit status is the only channel left, so it becomes exitError.
func say(stderr io.Writer, code int, format string, a ...any) int {
	if _, err := fmt.Fprintf(stderr, format, a...); err != nil {
		return exitError
	}
	return code
}

// exitCode is 0 only for a complete collection with no findings.
func exitCode(r report.Report) int {
	if r.Collection.Complete && len(r.Findings) == 0 {
		return exitClean
	}
	return exitAttention
}

type assessFlags struct {
	zip, assetID, inventory, evidence, out string
	collector, collectorSHA256             string
	maxZipBytes                            int64
}

func parseFlags(args []string, stderr io.Writer) (assessFlags, error) {
	var f assessFlags
	fs := flag.NewFlagSet("fiach assess", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&f.zip, "zip", "", "Velociraptor offline collection zip")
	fs.StringVar(&f.assetID, "asset-id", "", "inventory asset_id of the host the zip came from")
	fs.StringVar(&f.inventory, "inventory", "", "inventory CSV (version 2)")
	fs.StringVar(&f.evidence, "evidence", "", "evidence store directory")
	fs.StringVar(&f.out, "out", "", "report directory")
	fs.StringVar(&f.collector, "collector", "", "collector binary to hash")
	fs.StringVar(&f.collectorSHA256, "collector-sha256", "", "collector binary SHA-256, lowercase hex")
	fs.Int64Var(&f.maxZipBytes, "max-zip-bytes", 1<<30, "largest zip the evidence store accepts")
	if err := fs.Parse(args); err != nil {
		return f, fmt.Errorf("%w: %w", errUsage, err)
	}
	switch {
	case fs.NArg() != 0:
		return f, fmt.Errorf("%w: unexpected argument", errUsage)
	case f.zip == "" || f.assetID == "" || f.inventory == "" || f.evidence == "" || f.out == "":
		return f, fmt.Errorf("%w: -zip, -asset-id, -inventory, -evidence and -out are required", errUsage)
	case (f.collector == "") == (f.collectorSHA256 == ""):
		return f, fmt.Errorf("%w: give exactly one of -collector and -collector-sha256", errUsage)
	case f.collectorSHA256 != "" && !evidence.IsSHA256Hex(f.collectorSHA256):
		return f, fmt.Errorf("%w: -collector-sha256 is not 64 lowercase hex characters", errUsage)
	case f.maxZipBytes <= 0:
		return f, fmt.Errorf("%w: -max-zip-bytes must be positive", errUsage)
	}
	return f, nil
}

func runAssess(args []string, stdout, stderr io.Writer, now func() time.Time) (report.Report, error) {
	f, err := parseFlags(args, stderr)
	if err != nil {
		return report.Report{}, err
	}
	collectorSHA := f.collectorSHA256
	if f.collector != "" {
		if collectorSHA, err = hashFile(f.collector); err != nil {
			return report.Report{}, err
		}
	}
	invBytes, err := readInventory(f.inventory)
	if err != nil {
		return report.Report{}, err
	}
	inv, err := parseInventory(invBytes, "assess", stderr)
	if err != nil {
		return report.Report{}, err
	}
	store, err := evidence.Open(f.evidence, f.maxZipBytes)
	if err != nil {
		return report.Report{}, err
	}
	// Probed after Open, which only makes the store's own folders, and
	// before the report folder is made or any report is written.
	if err := requireHardLinks(f.evidence); err != nil {
		return report.Report{}, err
	}
	if err := os.MkdirAll(f.out, 0o700); err != nil {
		return report.Report{}, fmt.Errorf("create report directory %q: %w", f.out, oserr.Inner(err))
	}
	// Refuse before the run, so an existing report is never half replaced.
	if err := noReportIn(f.out); err != nil {
		return report.Report{}, err
	}

	zf, err := os.Open(f.zip)
	if err != nil {
		return report.Report{}, fmt.Errorf("open zip %q: %w", f.zip, oserr.Inner(err))
	}
	r, runErr := assess.Run(zf, assess.Config{
		Store:           store,
		Inventory:       inv,
		AssetID:         f.assetID,
		CollectorSHA256: collectorSHA,
		Limits:          velociraptor.DefaultCollectionLimits,
		Now:             now().UTC(),
		ToolVersion:     version(),
	})
	if err := errors.Join(runErr, zf.Close()); err != nil {
		return report.Report{}, err
	}

	if err := writeReports(f.out, r); err != nil {
		return report.Report{}, err
	}
	// The result line is what an operator reads first: a failed write of it
	// is an error, even though the report files exist.
	if _, err := fmt.Fprintf(stdout, "%s\nReport: %q and %q\n", r.Result, filepath.Join(f.out, "report.md"), filepath.Join(f.out, "report.json")); err != nil {
		return report.Report{}, fmt.Errorf("write result: %w", err)
	}
	return r, nil
}

func hashFile(path string) (_ string, err error) {
	f, err := os.Open(path) //nolint:gosec // G304: the operator names the collector binary.
	if err != nil {
		return "", fmt.Errorf("open collector %q: %w", path, oserr.Inner(err))
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("hash collector %q: %w", path, oserr.Inner(err))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// readInventory reads the inventory file once, with a size limit. The caller
// hashes and parses the same bytes.
func readInventory(path string) (_ []byte, err error) {
	f, err := os.Open(path) //nolint:gosec // G304: the operator names the inventory.
	if err != nil {
		return nil, fmt.Errorf("read inventory %q: %w", path, oserr.Inner(err))
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	data, err := io.ReadAll(io.LimitReader(f, asset.MaxInventoryBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read inventory %q: %w", path, oserr.Inner(err))
	}
	if len(data) > asset.MaxInventoryBytes {
		return nil, fmt.Errorf("inventory exceeds %d bytes", asset.MaxInventoryBytes)
	}
	return data, nil
}

// parseInventory reports rejected rows on stderr, under the command's name:
// an asset on a rejected row is unknown, so any collection from it shows as
// unverified.
func parseInventory(data []byte, cmd string, stderr io.Writer) (*asset.Inventory, error) {
	inv, rejected, err := asset.Load(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	for _, r := range rejected {
		if _, err := fmt.Fprintf(stderr, "fiach %s: inventory line %d rejected: %v\n", cmd, r.Line, r.Err); err != nil {
			return nil, fmt.Errorf("write warning: %w", err)
		}
	}
	return inv, nil
}

var reportNames = []string{"report.json", "report.md"}

func noReportIn(dir string) error {
	for _, name := range reportNames {
		_, err := os.Lstat(filepath.Join(dir, name))
		if err == nil {
			return fmt.Errorf("%q already holds %s: choose a new -out directory", dir, name)
		}
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("check report directory %q: %w", dir, oserr.Inner(err))
		}
	}
	return nil
}

// writeReports creates each file with O_EXCL, so a report that appeared
// since the check is not replaced either.
func writeReports(dir string, r report.Report) error {
	js, err := r.JSON()
	if err != nil {
		return err
	}
	for i, body := range [][]byte{js, r.Markdown()} {
		if err := writeNew(filepath.Join(dir, reportNames[i]), body); err != nil {
			return err
		}
	}
	return nil
}

func writeNew(path string, body []byte) (err error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: report path under the operator's -out.
	if err != nil {
		return fmt.Errorf("create file %q: %w", path, oserr.Inner(err))
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	if _, err := f.Write(body); err != nil {
		return fmt.Errorf("write file %q: %w", path, oserr.Inner(err))
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync file %q: %w", path, oserr.Inner(err))
	}
	return nil
}

// version names the build: the module version and the VCS revision, so a
// report says which Fiach made it.
func version() string {
	bi, _ := debug.ReadBuildInfo() // nil when the binary has no build data
	return versionOf(bi)
}

// versionOf is version for given build data. go test stamps no VCS data, so
// tests call this with the shape that a release build has.
func versionOf(bi *debug.BuildInfo) string {
	if bi == nil {
		return "unknown"
	}
	v := bi.Main.Version
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			v += " " + s.Value
		case "vcs.modified":
			if s.Value == "true" {
				v += " (modified)"
			}
		}
	}
	return v
}
