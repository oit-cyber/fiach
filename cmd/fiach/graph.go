package main

import (
	"bytes"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/oit-cyber/fiach/internal/asset"
	"github.com/oit-cyber/fiach/internal/cve"
	"github.com/oit-cyber/fiach/internal/evidence"
	"github.com/oit-cyber/fiach/internal/graph"
	"github.com/oit-cyber/fiach/internal/ingest/velociraptor"
	"github.com/oit-cyber/fiach/internal/oserr"
	"github.com/oit-cyber/fiach/internal/pathreport"
	"github.com/oit-cyber/fiach/internal/trust"
	"github.com/oit-cyber/fiach/internal/zone"
)

// Limits on the files that graph reads. The zone and conduit files and the
// inventory have their own limits in their packages.
const (
	maxCollectionsBytes = 4 << 20
	maxCollectionRows   = 100_000
	maxStoreKeyBytes    = 1024
)

// runGraph dispatches the graph subcommands.
func runGraph(args []string, stdout, stderr io.Writer, now func() time.Time) (int, error) {
	if len(args) == 0 {
		return exitUsage, fmt.Errorf("%w: the subcommand is load or paths", errUsage)
	}
	switch args[0] {
	case "load":
		return runGraphLoad(args[1:], stdout, stderr)
	case "paths":
		return runGraphPaths(args[1:], stdout, stderr, now)
	}
	return exitUsage, fmt.Errorf("%w: the subcommand is load or paths", errUsage)
}

// graphFlags are the flags that both subcommands share: the trust chain and
// the store.
type graphFlags struct{ people, customer, storeKey, store string }

func (g *graphFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&g.people, "people", "", "people list")
	fs.StringVar(&g.customer, "customer", "", "customer record (its .sig file sits beside it)")
	fs.StringVar(&g.storeKey, "storekey", "", "graph store key file (from keygen -store)")
	fs.StringVar(&g.store, "store", "", "graph store directory")
}

func (g graphFlags) complete() bool {
	return g.people != "" && g.customer != "" && g.storeKey != "" && g.store != ""
}

// openGraph runs the trust chain first, then reads the store key, and then
// opens the store, which takes the lock. The tenant is the customer_id of the
// verified record. Nothing else is read or written before the chain verifies.
func openGraph(g graphFlags) (*graph.Store, error) {
	chain, err := loadChain(g.people, g.customer)
	if err != nil {
		return nil, err
	}
	return openGraphOf(g, chain)
}

// openGraphOf reads the store key and opens the store of a verified chain.
// Opening the store takes the lock and makes the folder and its tenant marker
// when they are new, so a caller that has inputs to check does so first.
func openGraphOf(g graphFlags, chain trust.Chain) (*graph.Store, error) {
	key, err := loadStoreKey(g.storeKey)
	if err != nil {
		return nil, err
	}
	st, err := graph.Open(g.store, key, tenantOf(chain))
	if errors.Is(err, graph.ErrWrongTenant) {
		// A plain message: it names no customer, because the folder may hold
		// the data of another one.
		return nil, errors.New("the store folder belongs to another customer or key, or is not a Fiach store: use the store folder and key of this customer")
	}
	return st, err
}

func tenantOf(c trust.Chain) string { return c.Customer.CustomerID }

// loadStoreKey reads the key file: 64 lowercase hex characters and a newline,
// not readable by group or others.
func loadStoreKey(path string) (key [32]byte, err error) {
	f, err := os.Open(path) //nolint:gosec // G304: the operator names the key file.
	if err != nil {
		return key, fmt.Errorf("store key %q: %w", path, oserr.Inner(err))
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	st, err := f.Stat()
	if err != nil {
		return key, fmt.Errorf("store key %q: %w", path, oserr.Inner(err))
	}
	if st.Mode().Perm()&0o077 != 0 {
		return key, errors.New("store key: the file is open to group or others")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxStoreKeyBytes))
	if err != nil {
		return key, fmt.Errorf("store key %q: %w", path, oserr.Inner(err))
	}
	text, ok := strings.CutSuffix(string(b), "\n")
	raw, decodeErr := hex.DecodeString(text)
	if !ok || decodeErr != nil || len(raw) != len(key) || text != strings.ToLower(text) {
		return key, errors.New("store key: the file is not 64 lowercase hex characters and a newline")
	}
	copy(key[:], raw)
	if key == [32]byte{} {
		return key, errors.New("store key: the key is 32 zero bytes")
	}
	return key, nil
}

type graphLoadFlags struct {
	graphFlags
	inventory, zones, conduits, evidence, collections string
	cve, cveSig, aliases                              string
	maxZipBytes                                       int64
}

func parseGraphLoadFlags(args []string, stderr io.Writer) (graphLoadFlags, error) {
	var f graphLoadFlags
	fs := flag.NewFlagSet("fiach graph load", flag.ContinueOnError)
	fs.SetOutput(stderr)
	f.register(fs)
	fs.StringVar(&f.inventory, "inventory", "", "inventory CSV (version 2 or 3; version 3 for zones and firmware)")
	fs.StringVar(&f.zones, "zones", "", "zone register CSV")
	fs.StringVar(&f.conduits, "conduits", "", "conduit register CSV")
	fs.StringVar(&f.evidence, "evidence", "", "evidence store directory")
	fs.StringVar(&f.collections, "collections", "", "CSV of zip_sha256,asset_id rows, one for each zip that assess stored")
	fs.StringVar(&f.cve, "cve", "", "signed CVE bundle (optional: with none, the software is not checked)")
	fs.StringVar(&f.cveSig, "cve-sig", "", "signature of the CVE bundle (needs -cve)")
	fs.StringVar(&f.aliases, "aliases", "", "alias table CSV (optional, needs -cve)")
	fs.Int64Var(&f.maxZipBytes, "max-zip-bytes", 1<<30, "largest zip the evidence store accepts")
	if err := fs.Parse(args); err != nil {
		return f, fmt.Errorf("%w: %w", errUsage, err)
	}
	switch {
	case fs.NArg() != 0:
		return f, fmt.Errorf("%w: unexpected argument", errUsage)
	case !f.complete() || f.inventory == "" || f.zones == "" || f.conduits == "" || f.evidence == "" || f.collections == "":
		return f, fmt.Errorf("%w: -people, -customer, -storekey, -store, -inventory, -zones, -conduits, -evidence and -collections are required", errUsage)
	case (f.cve == "") != (f.cveSig == ""):
		return f, fmt.Errorf("%w: -cve and -cve-sig go together", errUsage)
	case f.cve == "" && f.aliases != "":
		return f, fmt.Errorf("%w: -aliases needs -cve", errUsage)
	case f.maxZipBytes <= 0:
		return f, fmt.Errorf("%w: -max-zip-bytes must be positive", errUsage)
	}
	return f, nil
}

// runGraphLoad reads the stored zips, the zones and the CVE data into the
// store of the customer. The order is: the chain, then the checks of the
// input files that need no store, then the store (and its lock), then the
// evidence writes. A bad record stops the run before any input is read. A bad
// input file leaves no store folder and no tenant marker. A locked store
// stops the run before any evidence write.
func runGraphLoad(args []string, stdout, stderr io.Writer) (code int, err error) {
	f, err := parseGraphLoadFlags(args, stderr)
	if err != nil {
		return exitUsage, err
	}
	chain, err := loadChain(f.people, f.customer)
	if err != nil {
		return exitError, err
	}
	files, err := readLoadFiles(f, stderr)
	if err != nil {
		return exitError, err
	}
	s, err := openGraphOf(f.graphFlags, chain)
	if err != nil {
		return exitError, err
	}
	defer func() {
		if cerr := s.Close(); cerr != nil {
			code, err = exitError, errors.Join(err, cerr)
		}
	}()

	in, closeInputs, err := readLoadInput(f, files)
	if err != nil {
		return exitError, err
	}
	defer func() { err = errors.Join(err, closeInputs()) }()

	sum, err := s.Load(in)
	if err != nil {
		return exitError, err
	}
	return printLoadSummary(stdout, sum)
}

// loadFiles are the input files of one load that need no store to check.
type loadFiles struct {
	inv      *asset.Inventory
	invBytes []byte
	reg      *zone.Register
	regFiles [2][]byte
	refs     []graph.CollectionRef
}

// readLoadFiles reads and checks the inventory, the zone register, the conduit
// list and the collections file. It touches no store, so a refused input
// leaves nothing behind. The zones are checked against the inventory here, so
// a refused load also writes no evidence.
func readLoadFiles(f graphLoadFlags, stderr io.Writer) (loadFiles, error) {
	var files loadFiles
	var err error
	if files.invBytes, err = readInventory(f.inventory); err != nil {
		return loadFiles{}, err
	}
	if files.inv, err = parseInventory(files.invBytes, "graph load", stderr); err != nil {
		return loadFiles{}, err
	}
	if files.reg, files.regFiles, err = readZones(f.zones, f.conduits); err != nil {
		return loadFiles{}, err
	}
	if err = graph.CheckInventoryZones(files.inv, files.reg); err != nil {
		return loadFiles{}, err
	}
	if files.refs, err = readCollections(f.collections); err != nil {
		return loadFiles{}, err
	}
	return files, nil
}

// readLoadInput puts the checked files in the evidence store and reads the CVE
// data. The inventory goes into the evidence store first, so that a firmware
// edge can point at its row. The returned function closes the CVE bundle.
func readLoadInput(f graphLoadFlags, files loadFiles) (_ graph.LoadInput, _ func() error, err error) {
	noClose := func() error { return nil }
	store, err := evidence.Open(f.evidence, f.maxZipBytes)
	if err != nil {
		return graph.LoadInput{}, noClose, err
	}
	if err := requireHardLinks(f.evidence); err != nil {
		return graph.LoadInput{}, noClose, err
	}
	// An inventory or a register file has no collector binary, so its own
	// SHA-256 stands in as the recorded provenance: it names the file and
	// nothing else.
	var hashes [3]string
	for i, file := range []struct {
		what string
		body []byte
		sha  string
	}{
		{"inventory", files.invBytes, files.inv.SHA256()},
		{"zone register", files.regFiles[0], sha256Hex(files.regFiles[0])},
		{"conduit list", files.regFiles[1], sha256Hex(files.regFiles[1])},
	} {
		hashes[i] = file.sha
		if _, err := store.Put(bytes.NewReader(file.body), hashes[i]); err != nil {
			return graph.LoadInput{}, noClose, fmt.Errorf("store %s: %w", file.what, err)
		}
	}
	in := graph.LoadInput{
		Store: store, Inventory: files.inv, InventorySHA256: hashes[0], ZonesSHA256: hashes[1], ConduitsSHA256: hashes[2],
		Zones: files.reg, Collections: files.refs, Limits: velociraptor.DefaultCollectionLimits,
	}
	if f.cve == "" {
		return in, noClose, nil
	}
	if in.Aliases, err = readAliases(f.aliases); err != nil {
		return graph.LoadInput{}, noClose, err
	}
	if in.Bundle, err = openBundle(f.cve, f.cveSig); err != nil {
		return graph.LoadInput{}, noClose, err
	}
	return in, in.Bundle.Close, nil
}

// withFile opens path and gives the reader to fn. The alias loader bounds its
// own input, so the file is not read whole here.
func withFile(path, what string, fn func(io.Reader) error) (err error) {
	f, err := os.Open(path) //nolint:gosec // G304: the operator names the file.
	if err != nil {
		return fmt.Errorf("read %s: %w", what, err)
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	return fn(f)
}

// readZones reads and parses the zone register and the conduit list. It
// returns their bytes too, so that the load can put them in the evidence
// store. A file above zone.MaxBytes is refused before it is parsed.
func readZones(zonesPath, conduitsPath string) (reg *zone.Register, files [2][]byte, err error) {
	if files[0], err = readLimited(zonesPath, zone.MaxBytes, "zone register"); err != nil {
		return nil, files, err
	}
	if files[1], err = readLimited(conduitsPath, zone.MaxBytes, "conduit register"); err != nil {
		return nil, files, err
	}
	if reg, err = zone.LoadZones(bytes.NewReader(files[0])); err != nil {
		return nil, files, err
	}
	if err = reg.LoadConduits(bytes.NewReader(files[1])); err != nil {
		return nil, files, err
	}
	return reg, files, nil
}

func readAliases(path string) (*cve.Aliases, error) {
	if path == "" {
		return nil, nil
	}
	var a *cve.Aliases
	err := withFile(path, "alias table", func(r io.Reader) (e error) { a, e = cve.LoadAliases(r); return e })
	return a, err
}

// openBundle verifies the CVE bundle against the built-in release key.
func openBundle(path, sigPath string) (*cve.Bundle, error) {
	key, err := builtinKey()
	if err != nil {
		return nil, err
	}
	sig, err := readLimited(sigPath, maxSigBytes, "CVE bundle signature")
	if err != nil {
		return nil, err
	}
	return cve.Open(path, sig, key)
}

// readCollections reads the CSV of zip_sha256,asset_id rows. It rejects the
// whole file on the first broken rule. An error names the line and the rule,
// never the bytes of the row.
func readCollections(path string) ([]graph.CollectionRef, error) {
	data, err := readLimited(path, maxCollectionsBytes, "collections file")
	if err != nil {
		return nil, err
	}
	cr := csv.NewReader(bytes.NewReader(data))
	cr.FieldsPerRecord = 2
	head, err := cr.Read()
	if err != nil || head[0] != "zip_sha256" || head[1] != "asset_id" {
		return nil, errors.New("collections file: the header is not zip_sha256,asset_id")
	}
	var refs []graph.CollectionRef
	seen := map[string]int{} // zip hash to the line of its first row
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			// FieldPos panics when Read returned no record, so the line of a
			// broken row comes from the parse error.
			line := 0
			var pe *csv.ParseError
			if errors.As(err, &pe) {
				line = pe.StartLine
			}
			return nil, fmt.Errorf("collections file: line %d is not a row of two fields", line)
		}
		line, _ := cr.FieldPos(0)
		if len(refs) == maxCollectionRows {
			return nil, fmt.Errorf("collections file: more than %d rows", maxCollectionRows)
		}
		ref := graph.CollectionRef{ZipSHA256: rec[0], AssetID: rec[1]}
		if err := graph.CheckCollectionRef(ref); err != nil {
			return nil, fmt.Errorf("collections file: line %d: %w", line, err)
		}
		if first, dup := seen[ref.ZipSHA256]; dup {
			return nil, fmt.Errorf("collections file: line %d repeats the zip of line %d", line, first)
		}
		seen[ref.ZipSHA256] = line
		refs = append(refs, ref)
	}
	if len(refs) == 0 {
		return nil, errors.New("collections file: no rows")
	}
	return refs, nil
}

// printLoadSummary writes the counts. Each name goes through %q. A person must
// read the result when a host is not verified or has a gap: the exit status is
// then exitAttention, as for assess.
func printLoadSummary(stdout io.Writer, sum graph.LoadSummary) (int, error) {
	attention := 0
	for _, c := range sum.Coverage {
		if !c.Complete {
			attention++
		}
	}
	cveLine := "CVE: not loaded, the software was not checked"
	if sum.CVE {
		cveLine = fmt.Sprintf("CVE: %d vulnerability matches", sum.Vulnerabilities)
	}
	if _, err := fmt.Fprintf(stdout, "Loaded %d hosts and %d edges. %d peer rows skipped. %d rejected rows.\n%s\n",
		sum.Hosts, sum.Edges, sum.SkippedPeers, len(sum.Rejected), cveLine); err != nil {
		return exitError, fmt.Errorf("write summary: %w", err)
	}
	if sum.InventoryVersion == 2 {
		if _, err := fmt.Fprintln(stdout, "Note: inventory version 2: no zones and no OT firmware. Use version 3 for zones and firmware."); err != nil {
			return exitError, fmt.Errorf("write summary: %w", err)
		}
	}
	for _, c := range sum.Coverage {
		if c.Complete {
			continue
		}
		if _, err := fmt.Fprintf(stdout, "Attention: asset %q verified %t, gaps %q\n", c.AssetID, c.Verified, c.Gaps); err != nil {
			return exitError, fmt.Errorf("write summary: %w", err)
		}
	}
	if attention > 0 {
		return exitAttention, nil
	}
	return exitClean, nil
}

// queryNames maps the -query values to the report queries.
var queryNames = []string{"reach-ot", "blast", "credential", "conduit", "vuln"}

type graphPathsFlags struct {
	graphFlags
	query, out string
	hops, max  int
}

func parseGraphPathsFlags(args []string, stderr io.Writer) (graphPathsFlags, error) {
	var f graphPathsFlags
	fs := flag.NewFlagSet("fiach graph paths", flag.ContinueOnError)
	fs.SetOutput(stderr)
	f.register(fs)
	fs.StringVar(&f.query, "query", "", "reach-ot, blast, credential, conduit or vuln")
	fs.IntVar(&f.hops, "hops", graph.DefaultLimits.Hops, "longest path in edges, 1 to 10")
	fs.IntVar(&f.max, "max", graph.DefaultLimits.Max, "most results in each list")
	fs.StringVar(&f.out, "out", "", "report file name: FILE.json and FILE.md are created")
	if err := fs.Parse(args); err != nil {
		return f, fmt.Errorf("%w: %w", errUsage, err)
	}
	switch {
	case fs.NArg() != 0:
		return f, fmt.Errorf("%w: unexpected argument", errUsage)
	case !f.complete() || f.query == "" || f.out == "":
		return f, fmt.Errorf("%w: -people, -customer, -storekey, -store, -query and -out are required", errUsage)
	case !contains(queryNames, f.query):
		return f, fmt.Errorf("%w: -query is one of %s", errUsage, strings.Join(queryNames, ", "))
	case f.hops < 1 || f.hops > 10:
		return f, fmt.Errorf("%w: -hops is 1 to 10", errUsage)
	case f.max < 1:
		return f, fmt.Errorf("%w: -max must be at least 1", errUsage)
	}
	return f, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// writeReport is writeNew. A test replaces it to make one write fail.
var writeReport = writeNew

// runGraphPaths runs one query and writes FILE.json and FILE.md. It refuses
// before any work when either file exists.
func runGraphPaths(args []string, stdout, stderr io.Writer, now func() time.Time) (code int, err error) {
	f, err := parseGraphPathsFlags(args, stderr)
	if err != nil {
		return exitUsage, err
	}
	names := []string{f.out + ".json", f.out + ".md"}
	for _, p := range names {
		if _, err := os.Lstat(p); err == nil {
			return exitError, fmt.Errorf("%q exists: choose a new -out", p)
		} else if !errors.Is(err, os.ErrNotExist) {
			return exitError, fmt.Errorf("check report file %q: %w", p, oserr.Inner(err))
		}
	}
	s, err := openGraph(f.graphFlags)
	if err != nil {
		return exitError, err
	}
	defer func() {
		if cerr := s.Close(); cerr != nil {
			code, err = exitError, errors.Join(err, cerr)
		}
	}()
	res, err := runQuery(s, f.query, graph.Limits{Hops: f.hops, Max: f.max})
	if err != nil {
		return exitError, err
	}
	rep := pathreport.Build(res, now().UTC(), version())
	js, err := rep.JSON()
	if err != nil {
		return exitError, err
	}
	for i, body := range [][]byte{js, rep.Markdown()} {
		if err := writeReport(names[i], body); err != nil {
			// Remove the files that this run made, so that a rerun with the same
			// -out is not refused. The file that failed is not removed: when the
			// failure was "exists", it belongs to someone else.
			for _, made := range names[:i] {
				err = errors.Join(err, os.Remove(made))
			}
			return exitError, err
		}
	}
	if _, err := fmt.Fprintf(stdout, "Report: %q and %q\n", names[0], names[1]); err != nil {
		return exitError, fmt.Errorf("write result: %w", err)
	}
	return exitClean, nil
}

func runQuery(s *graph.Store, query string, l graph.Limits) (graph.Result, error) {
	switch query {
	case "reach-ot":
		return s.ReachOT(l)
	case "blast":
		return s.Blast(l)
	case "credential":
		return s.CredentialBridge(l)
	case "conduit":
		return s.UndeclaredConduits(l)
	}
	return s.VulnerableSteppingStones(l)
}
