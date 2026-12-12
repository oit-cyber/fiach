package velociraptor

import (
	"archive/zip"
	"bytes"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	// ErrBadCollection means the zip is not a well-formed offline collection.
	ErrBadCollection = errors.New("velociraptor: bad collection")
	// ErrEncrypted means the collection is encrypted. Fiach reads plain
	// collections only for now.
	ErrEncrypted = errors.New("velociraptor: encrypted collection, not supported")
	// ErrTooLarge means a limit stopped the read. It comes with
	// ErrBadCollection.
	ErrTooLarge = errors.New("velociraptor: collection over a limit")
)

// CollectionLimits bound the work a collection can cause.
type CollectionLimits struct {
	// MaxEntries is the most zip entries.
	MaxEntries int
	// MaxFileBytes is the most decompressed bytes of any one file read. The
	// limit applies to the bytes actually inflated, not to the header.
	MaxFileBytes int64
	// MaxRatio is the most decompressed bytes for each compressed byte of
	// any file read. JSON results compress well, but not 200 to 1.
	MaxRatio int64
	// MaxTotalBytes is the most decompressed bytes of all files read.
	MaxTotalBytes int64
}

// DefaultCollectionLimits suit a triage collection of results and logs.
var DefaultCollectionLimits = CollectionLimits{MaxEntries: 100_000, MaxFileBytes: 256 << 20, MaxRatio: 200, MaxTotalBytes: 1 << 30}

// HostInfo is what the endpoint said about itself in client_info.json. The
// endpoint may be compromised: none of it identifies the host on its own.
// Values are kept exact; escape them for display.
type HostInfo struct {
	Hostname string
	Fqdn     string
	HostID   string
	OS       string
	// IsAdmin is false when the collector ran without administrator rights.
	// Memory scans then did not run, so a clean result is not a clean host.
	IsAdmin bool
}

// Artifact is one requested artifact's results file.
type Artifact struct {
	// Raw is the file exactly as stored in the zip: the evidence.
	Raw []byte
	// Rows is Raw without the end row. Offsets in Rows are offsets in Raw.
	Rows []byte
	// Ended is true when the last row is the Fiach end row. A Fiach artifact
	// emits it only after its query finished, so a timeout or a cut file
	// leaves it out.
	Ended bool
}

// EndRow is the last row of every Fiach artifact.
const EndRow = `{"FiachEnd":"fiach.end.v1"}` + "\n"

// Collection is the part of a Velociraptor offline collection that Fiach
// reads.
type Collection struct {
	Host      HostInfo
	SessionID string
	// CreatedAt is when the collection ran, by the host's clock (UTC).
	CreatedAt time.Time
	// DeclaredRows is total_collected_rows from collection_context.json.
	// CountedRows is the rows found in every results file.
	DeclaredRows int64
	CountedRows  int64
	// Results holds each requested artifact that has a results file.
	Results map[string]Artifact
	// Params holds each artifact's request parameters by name, for example
	// the YARA rules that produced the hits.
	Params map[string]map[string]string
	// Unread names each artifact with a results file that the caller did not
	// ask for, sorted. Their rows are counted, never parsed.
	Unread []string

	wanted           []string
	requested        []string
	stats            []queryStat
	errorLogLines    int
	queryRowMismatch bool
}

// Gap names one reason a collection is incomplete. Gap text is fixed: it
// never holds collection content.
const (
	GapNotAdmin        = "collector ran without administrator rights: memory was not scanned"
	GapErrorLogged     = "the collection log holds errors"
	GapNoEndRow        = "an artifact has no end row: it timed out or its results were cut"
	GapArtifactMissing = "a requested artifact has no results file"
	GapTotalRows       = "total row count differs from collection_context.json"
	GapArtifactRows    = "a query's row count differs from its results files"
	GapNoQueryStats    = "collection_context.json has no query statistics: rows could not be checked"
	GapNotRequested    = "a requested artifact is not in the collection's own request list"
)

// Gaps lists why the collection is incomplete, or nothing when no check
// found a gap. Velociraptor 0.77.4 records no per-artifact status: a timeout
// exits 0 with state 2, and errors appear only in log.json and name no
// artifact. So these checks look for positive evidence of completion.
func (c *Collection) Gaps() []string {
	var gaps []string
	if !c.Host.IsAdmin {
		gaps = append(gaps, GapNotAdmin)
	}
	if c.errorLogLines > 0 {
		gaps = append(gaps, GapErrorLogged)
	}
	missing, unended := false, false
	for _, name := range c.wanted {
		a, ok := c.Results[name]
		switch {
		case !ok:
			missing = true
		case !a.Ended:
			unended = true
		}
	}
	if missing {
		gaps = append(gaps, GapArtifactMissing)
	}
	if unended {
		gaps = append(gaps, GapNoEndRow)
	}
	if c.DeclaredRows != c.CountedRows {
		gaps = append(gaps, GapTotalRows)
	}
	if c.queryRowMismatch {
		gaps = append(gaps, GapArtifactRows)
	}
	if len(c.stats) == 0 {
		gaps = append(gaps, GapNoQueryStats)
	}
	for _, name := range c.wanted {
		if !slices.Contains(c.requested, name) {
			gaps = append(gaps, GapNotRequested)
			break
		}
	}
	return gaps
}

const (
	maxNameLen      = 4096
	maxMetadataSize = 1 << 20
	resultsPrefix   = "results/"
	resultsSuffix   = ".json"
)

// ReadCollection reads a plain Velociraptor offline collection zip of the
// given size. It returns the host information, the row counts, the request
// parameters, and the results of the artifacts named in want. It reads
// nothing else, extracts nothing to disk, and refuses an encrypted
// collection with ErrEncrypted.
//
// The zip is hostile input: entry names that are duplicated, absolute,
// contain "..", a backslash or NUL, or are not UTF-8, and symlink entries,
// reject the whole zip, because two readers could disagree about which file
// a name means. Errors name the rule only, never an entry name.
func ReadCollection(r io.ReaderAt, size int64, want []string, lim CollectionLimits) (*Collection, error) {
	if lim.MaxEntries <= 0 || lim.MaxFileBytes <= 0 || lim.MaxRatio <= 0 || lim.MaxTotalBytes <= 0 {
		return nil, errors.New("velociraptor: collection limits must be positive")
	}
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return nil, fmt.Errorf("%w: not a zip", ErrBadCollection)
	}
	if len(zr.File) > lim.MaxEntries {
		return nil, fmt.Errorf("%w: %w: more than %d entries", ErrBadCollection, ErrTooLarge, lim.MaxEntries)
	}

	// Entries of a well-formed zip do not overlap, so their compressed data
	// fits in the file. Overlapping entries would let one small stream be
	// inflated many times, and the ratio cap trusts each compressed size.
	var compressed uint64
	for _, f := range zr.File {
		compressed += f.CompressedSize64
		if compressed > uint64(size) || compressed < f.CompressedSize64 { //nolint:gosec // size is a positive file length
			return nil, fmt.Errorf("%w: entries claim more compressed data than the zip holds", ErrBadCollection)
		}
	}

	byName := make(map[string]*zip.File, len(zr.File))
	folded := make(map[string]bool, len(zr.File))
	for i, f := range zr.File {
		if err := checkEntry(f); err != nil {
			return nil, fmt.Errorf("entry %d: %w", i, err)
		}
		// unzip on a case-insensitive file system merges names that differ
		// only in case, so they are duplicates too.
		if folded[asciiLower(f.Name)] {
			return nil, fmt.Errorf("%w: entry %d: duplicate name", ErrBadCollection, i)
		}
		folded[asciiLower(f.Name)] = true
		byName[f.Name] = f
	}
	if byName["metadata.json"] != nil && byName["data.zip"] != nil {
		return nil, ErrEncrypted
	}

	c := &Collection{Results: map[string]Artifact{}, wanted: slices.Clone(want)}
	in := &inflater{lim: lim}
	if err := c.readMetadata(byName, in); err != nil {
		return nil, err
	}
	if err := c.readLog(byName, in); err != nil {
		return nil, err
	}
	// The canonical form gives each artifact one possible name, and
	// duplicate names are refused above, so no artifact has two files.
	counted := map[string]int64{}
	for i, f := range zr.File {
		artifact, ok := resultsArtifact(f.Name)
		if !ok {
			continue
		}
		if artifact == "" {
			return nil, fmt.Errorf("%w: entry %d: results name is not in canonical form", ErrBadCollection, i)
		}
		b, err := in.read(f, lim.MaxFileBytes)
		if err != nil {
			return nil, fmt.Errorf("entry %d: %w", i, err)
		}
		if len(b) > 0 && b[len(b)-1] != '\n' {
			return nil, fmt.Errorf("%w: entry %d: results do not end with a newline", ErrBadCollection, i)
		}
		rows := int64(bytes.Count(b, []byte("\n")))
		c.CountedRows += rows
		counted[artifact] += rows
		if !slices.Contains(want, artifact) {
			c.Unread = append(c.Unread, artifact)
			continue
		}
		hitRows, ended := bytes.CutSuffix(b, []byte(EndRow))
		c.Results[artifact] = Artifact{Raw: b, Rows: hitRows, Ended: ended}
	}
	slices.Sort(c.Unread)
	c.compareQueryRows(counted)
	return c, nil
}

func checkEntry(f *zip.File) error {
	n := f.Name
	switch {
	case n == "" || len(n) > maxNameLen || !utf8.ValidString(n):
		return fmt.Errorf("%w: name empty, too long or not UTF-8", ErrBadCollection)
	case strings.HasPrefix(n, "/") || strings.ContainsAny(n, "\\\x00"):
		return fmt.Errorf("%w: name absolute or holds a backslash or NUL", ErrBadCollection)
	case slices.ContainsFunc(strings.Split(n, "/"), func(e string) bool { return e == "" || e == "." || e == ".." }):
		// Empty and "." elements are dropped by unzip, so two names could
		// land on one file; ".." leaves the extraction directory.
		return fmt.Errorf("%w: name holds an empty, \".\" or \"..\" element", ErrBadCollection)
	case f.Mode()&fs.ModeSymlink != 0:
		return fmt.Errorf("%w: symlink entry", ErrBadCollection)
	case f.Flags&0x1 != 0:
		return ErrEncrypted
	case f.Method != zip.Store && f.Method != zip.Deflate:
		return fmt.Errorf("%w: compression method not store or deflate", ErrBadCollection)
	}
	return nil
}

// resultsArtifact reports whether name is a results file and gives its
// artifact name, or "" when the name is not in canonical form. Velociraptor
// escapes "/" in an artifact name as %2F; any other escape could give a
// second name for one artifact, so it is refused.
func resultsArtifact(name string) (string, bool) {
	if !strings.HasPrefix(name, resultsPrefix) || !strings.HasSuffix(name, resultsSuffix) {
		return "", false
	}
	escaped := strings.TrimSuffix(strings.TrimPrefix(name, resultsPrefix), resultsSuffix)
	if strings.Contains(escaped, "/") {
		return "", false
	}
	if escaped == "" || strings.Contains(strings.ReplaceAll(escaped, "%2F", ""), "%") {
		return "", true
	}
	return strings.ReplaceAll(escaped, "%2F", "/"), true
}

// inflater reads entries within the per-file limit, the ratio cap and a
// budget for all entries together.
type inflater struct {
	lim  CollectionLimits
	used int64
}

// read inflates one entry. It stops at the lowest of the file limit, the
// ratio cap times the compressed size, and the rest of the total budget,
// whatever the header says about the uncompressed size. Reading to EOF makes
// archive/zip check the size and the CRC.
func (in *inflater) read(f *zip.File, fileLimit int64) ([]byte, error) {
	maxBytes := min(fileLimit, in.lim.MaxTotalBytes-in.used)
	// All limits are positive (ReadCollection checks), so the conversions
	// cannot overflow.
	if c := f.CompressedSize64; c <= uint64(maxBytes/in.lim.MaxRatio) { //nolint:gosec // positive, see above
		maxBytes = int64(c) * in.lim.MaxRatio //nolint:gosec // bounded by the check above
	}
	rc, err := f.Open()
	if err != nil {
		return nil, fmt.Errorf("%w: cannot open entry", ErrBadCollection)
	}
	b, err := io.ReadAll(io.LimitReader(rc, maxBytes+1))
	closeErr := rc.Close()
	in.used += int64(len(b))
	switch {
	case err != nil:
		return nil, fmt.Errorf("%w: entry data does not inflate or fails its CRC", ErrBadCollection)
	case int64(len(b)) > maxBytes:
		return nil, fmt.Errorf("%w: %w: entry over the file limit, the ratio cap or the total budget", ErrBadCollection, ErrTooLarge)
	case closeErr != nil:
		return nil, fmt.Errorf("%w: close entry", ErrBadCollection)
	}
	return b, nil
}

// asciiLower folds ASCII letters only, as a case-insensitive file system
// compares names. Unicode folding would merge more than it does.
func asciiLower(s string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

type queryStat struct {
	Names      []string `json:"names_with_response"`
	ResultRows int64    `json:"result_rows"`
}

func (c *Collection) readMetadata(byName map[string]*zip.File, in *inflater) error {
	var info struct {
		Hostname string `json:"Hostname"`
		Fqdn     string `json:"Fqdn"`
		HostID   string `json:"HostID"`
		OS       string `json:"OS"`
		IsAdmin  bool   `json:"IsAdmin"`
	}
	if err := readJSON(byName, "client_info.json", in, &info); err != nil {
		return err
	}
	var ctx struct {
		SessionID string `json:"session_id"`
		// CreateTime is nanoseconds since 1970. A pointer tells a missing
		// value from zero; both are refused.
		CreateTime *int64 `json:"create_time"`
		Rows       int64  `json:"total_collected_rows"`
		Request    struct {
			Artifacts []string `json:"artifacts"`
			Specs     []struct {
				Artifact   string `json:"artifact"`
				Parameters struct {
					Env []struct {
						Key   string `json:"key"`
						Value string `json:"value"`
					} `json:"env"`
				} `json:"parameters"`
			} `json:"specs"`
		} `json:"request"`
		QueryStats []queryStat `json:"query_stats"`
	}
	if err := readJSON(byName, "collection_context.json", in, &ctx); err != nil {
		return err
	}
	if ctx.Rows < 0 {
		return fmt.Errorf("%w: collection_context.json: negative row count", ErrBadCollection)
	}
	// Findings take this time as when they were observed, so it must be a
	// real time: after 1970 and before 2201, the range parse accepts for
	// process start times.
	if ctx.CreateTime == nil || *ctx.CreateTime <= 0 || !time.Unix(0, *ctx.CreateTime).Before(maxStartTime) {
		return fmt.Errorf("%w: collection_context.json: create_time missing or outside 1970..2200", ErrBadCollection)
	}
	// A repeated artifact or parameter is ambiguous: refuse rather than pick.
	c.Params = map[string]map[string]string{}
	for _, s := range ctx.Request.Specs {
		if _, dup := c.Params[s.Artifact]; dup {
			return fmt.Errorf("%w: collection_context.json: artifact requested twice", ErrBadCollection)
		}
		p := map[string]string{}
		for _, kv := range s.Parameters.Env {
			if _, dup := p[kv.Key]; dup {
				return fmt.Errorf("%w: collection_context.json: parameter given twice", ErrBadCollection)
			}
			p[kv.Key] = kv.Value
		}
		c.Params[s.Artifact] = p
	}
	c.Host = HostInfo{Hostname: info.Hostname, Fqdn: info.Fqdn, HostID: info.HostID, OS: info.OS, IsAdmin: info.IsAdmin}
	c.SessionID = ctx.SessionID
	c.CreatedAt = time.Unix(0, *ctx.CreateTime).UTC()
	c.DeclaredRows = ctx.Rows
	c.stats = ctx.QueryStats
	c.requested = ctx.Request.Artifacts
	return nil
}

// readLog counts error lines. Velociraptor logs some errors at level ERROR
// and others at level DEFAULT with an "ERROR:" prefix, so both count.
func (c *Collection) readLog(byName map[string]*zip.File, in *inflater) error {
	f := byName["log.json"]
	if f == nil {
		return fmt.Errorf("%w: log.json missing", ErrBadCollection)
	}
	b, err := in.read(f, in.lim.MaxFileBytes)
	if err != nil {
		return fmt.Errorf("log.json: %w", err)
	}
	n := 0
	for line := range bytes.Lines(b) {
		n++
		var l struct {
			Level   string `json:"level"`
			Message string `json:"message"`
		}
		if err := json.Unmarshal(line, &l); err != nil {
			return fmt.Errorf("%w: log.json line %d is not a log entry", ErrBadCollection, n)
		}
		if l.Level == "ERROR" || strings.HasPrefix(l.Message, "ERROR:") {
			c.errorLogLines++
		}
	}
	return nil
}

// compareQueryRows checks each query's result_rows against the rows found in
// the results files of the artifacts it names.
func (c *Collection) compareQueryRows(counted map[string]int64) {
	for _, s := range c.stats {
		var sum int64
		for _, name := range s.Names {
			sum += counted[name]
		}
		if sum != s.ResultRows {
			c.queryRowMismatch = true
		}
	}
}

// readJSON decodes a metadata file. Unknown members are allowed: these files
// gain fields between Velociraptor versions, and Fiach reads only a few.
func readJSON(byName map[string]*zip.File, name string, in *inflater, v any) error {
	f := byName[name]
	if f == nil {
		return fmt.Errorf("%w: %s missing", ErrBadCollection, name)
	}
	b, err := in.read(f, min(in.lim.MaxFileBytes, maxMetadataSize))
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%w: %s is not valid JSON of the expected shape", ErrBadCollection, name)
	}
	return nil
}
