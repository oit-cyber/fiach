package cve

import (
	"bufio"
	"compress/gzip"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/oit-cyber/fiach/internal/oserr"
)

// idPattern is a CVE ID. The sequence number is at most nine digits, so it
// fits an int on every platform.
var idPattern = regexp.MustCompile(`^CVE-([0-9]{4})-([0-9]{4,9})$`)

// ErrRecord means one cvelistV5 file is not a record that Build accepts.
var ErrRecord = errors.New("cve: invalid cvelistV5 record")

// cvelistV5 file shape. Unknown members are ignored: the schema is large and
// belongs to another party. Only the members below reach the bundle.
type cveFile struct {
	DataType string `json:"dataType"`
	Meta     struct {
		ID        string `json:"cveId"`
		State     string `json:"state"`
		Published string `json:"datePublished"`
	} `json:"cveMetadata"`
	Containers struct {
		CNA struct {
			Affected    []Affected `json:"affected"`
			Solutions   []langText `json:"solutions"`
			Workarounds []langText `json:"workarounds"`
			References  []struct {
				URL string `json:"url"`
			} `json:"references"`
		} `json:"cna"`
		ADP []struct {
			Provider struct {
				ShortName string `json:"shortName"`
			} `json:"providerMetadata"`
			Affected []Affected `json:"affected"`
		} `json:"adp"`
	} `json:"containers"`
}

type langText struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

// parseCVERecord reads one cvelistV5 file. keep is false for a REJECTED
// record and for a record that names no affected product. An error names the
// rule and a byte offset, never the content.
func parseCVERecord(data []byte) (rec Record, keep bool, err error) {
	var f cveFile
	if err := json.Unmarshal(data, &f); err != nil {
		return Record{}, false, fmt.Errorf("%w: not valid for the expected shape at byte %d", ErrRecord, offset(err))
	}
	if f.DataType != "CVE_RECORD" {
		return Record{}, false, fmt.Errorf("%w: dataType is not CVE_RECORD", ErrRecord)
	}
	if !idPattern.MatchString(f.Meta.ID) {
		return Record{}, false, fmt.Errorf("%w: cveId is not a CVE ID", ErrRecord)
	}
	switch f.Meta.State {
	case "REJECTED":
		return Record{}, false, nil
	case "PUBLISHED":
	default:
		return Record{}, false, fmt.Errorf("%w: state is not PUBLISHED or REJECTED", ErrRecord)
	}

	rec = Record{ID: f.Meta.ID, Published: f.Meta.Published}
	cna := f.Containers.CNA
	for _, a := range cna.Affected {
		a.Source = "cna"
		rec.Affected = append(rec.Affected, a)
	}
	for _, adp := range f.Containers.ADP {
		src := adp.Provider.ShortName
		if src == "" {
			src = "adp"
		}
		for _, a := range adp.Affected {
			a.Source = src
			rec.Affected = append(rec.Affected, a)
		}
	}
	if len(rec.Affected) == 0 {
		return Record{}, false, nil
	}
	rec.Solutions = englishText(cna.Solutions)
	rec.Workarounds = englishText(cna.Workarounds)
	for _, r := range cna.References {
		if r.URL != "" {
			rec.References = append(rec.References, r.URL)
		}
	}
	return rec, true, nil
}

// englishText keeps the non-empty text whose language is en or en-*.
func englishText(in []langText) []string {
	var out []string
	for _, t := range in {
		if (t.Lang == "en" || strings.HasPrefix(t.Lang, "en-")) && t.Value != "" {
			out = append(out, t.Value)
		}
	}
	return out
}

// source is one cvelistV5 file, ordered by its CVE ID.
type source struct {
	year, seq int
	rel       string // path relative to the root
}

// Build reads the cvelistV5 tree under cvelistRoot/cves and writes the gzip
// JSON-lines bundle to w: one Record per line, sorted by CVE ID (year, then
// sequence number, both numeric), then the End record. The bytes depend only
// on the tree, the commit and the date. A file that does not parse is counted
// in End.Unparsed and never repaired. A file or record over MaxRecordBytes,
// or a stream over MaxBundleBytes, is an error and never truncated.
func Build(cvelistRoot, commit, date string, w io.Writer) (End, error) {
	if err := checkMeta(commit, date); err != nil {
		return End{}, err
	}
	srcs, unparsed, err := listSources(cvelistRoot)
	if err != nil {
		return End{}, err
	}

	zw := gzip.NewWriter(w) // zero MTIME: equal input gives equal bytes
	out := &lineWriter{w: bufio.NewWriter(zw)}
	end := End{End: Format, Commit: commit, Date: date}
	for _, s := range srcs {
		rec, keep, err := readSource(cvelistRoot, s)
		if errors.Is(err, ErrRecord) {
			unparsed++
			continue
		}
		if err != nil {
			return End{}, err
		}
		if !keep {
			continue
		}
		if err := out.write(rec, s.rel); err != nil {
			return End{}, err
		}
		end.Records++
	}
	end.Unparsed = unparsed
	if err := out.write(end, "end record"); err != nil {
		return End{}, err
	}
	if err := out.w.Flush(); err != nil {
		return End{}, fmt.Errorf("cve: write bundle: %w", oserr.Inner(err))
	}
	if err := zw.Close(); err != nil {
		return End{}, fmt.Errorf("cve: write bundle: %w", oserr.Inner(err))
	}
	return end, nil
}

// listSources returns the files named CVE-*.json under cves/, sorted by ID.
// A name that starts with CVE- but is not a CVE ID counts as unparsed. Other
// names (cves/delta.json) are not records. A symlink or other special file
// is an error: the tree is a plain checkout.
func listSources(root string) (srcs []source, unparsed int, err error) {
	base := filepath.Join(root, "cves")
	if st, err := os.Stat(base); err != nil || !st.IsDir() {
		return nil, 0, errors.New("cve: the root has no cves/ directory")
	}
	err = filepath.WalkDir(base, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if !d.Type().IsRegular() {
			return fmt.Errorf("cve: %q is not a regular file", rel)
		}
		name := d.Name()
		if !strings.HasPrefix(name, "CVE-") || !strings.HasSuffix(name, ".json") {
			return nil
		}
		m := idPattern.FindStringSubmatch(strings.TrimSuffix(name, ".json"))
		if m == nil {
			unparsed++
			return nil
		}
		year, err1 := strconv.Atoi(m[1])
		seq, err2 := strconv.Atoi(m[2])
		if err1 != nil || err2 != nil { // unreachable: idPattern bounds the digits
			unparsed++
			return nil
		}
		srcs = append(srcs, source{year: year, seq: seq, rel: rel})
		return nil
	})
	if err != nil {
		return nil, 0, fmt.Errorf("cve: walk cves: %w", bareErr(err))
	}
	sort.Slice(srcs, func(i, j int) bool {
		if srcs[i].year != srcs[j].year {
			return srcs[i].year < srcs[j].year
		}
		return srcs[i].seq < srcs[j].seq
	})
	for i := 1; i < len(srcs); i++ {
		if srcs[i].year == srcs[i-1].year && srcs[i].seq == srcs[i-1].seq {
			return nil, 0, fmt.Errorf("cve: two files for one CVE ID: %q and %q", srcs[i-1].rel, srcs[i].rel)
		}
	}
	return srcs, unparsed, nil
}

// readSource reads and parses one file. ErrRecord means the file is bad. Any
// other error stops the build.
func readSource(root string, s source) (Record, bool, error) {
	f, err := os.Open(filepath.Join(root, filepath.FromSlash(s.rel))) //nolint:gosec // the path comes from the walk
	if err != nil {
		return Record{}, false, fmt.Errorf("cve: open %q: %w", s.rel, bareErr(err))
	}
	defer f.Close() //nolint:errcheck // read only: a close error loses nothing
	// Read one byte over the limit, so a file at the limit passes and a larger
	// file is refused whatever its size claims.
	data, err := io.ReadAll(io.LimitReader(f, MaxRecordBytes+1))
	if err != nil {
		return Record{}, false, fmt.Errorf("cve: read %q: %w", s.rel, bareErr(err))
	}
	if len(data) > MaxRecordBytes {
		return Record{}, false, fmt.Errorf("%w: %q is larger than %d bytes", ErrLimit, s.rel, MaxRecordBytes)
	}
	rec, keep, err := parseCVERecord(data)
	if err != nil {
		return Record{}, false, err
	}
	if keep && rec.ID != strings.TrimSuffix(filepath.Base(s.rel), ".json") {
		return Record{}, false, fmt.Errorf("%w: cveId differs from the file name", ErrRecord)
	}
	return rec, keep, nil
}

// lineWriter writes JSON lines and enforces both size limits.
type lineWriter struct {
	w     *bufio.Writer
	total int64
}

// bareErr drops the path that an fs error carries. The path is quoted by the
// caller, and a raw path could hold control bytes or a right-to-left override.
func bareErr(err error) error {
	if pe, ok := errors.AsType[*fs.PathError](err); ok {
		return pe.Err
	}
	return err
}

// checkMeta applies the commit and date rules that Build writes and Each reads.
func checkMeta(commit, date string) error {
	if len(commit) != 40 || strings.Trim(commit, "0123456789abcdef") != "" {
		return fmt.Errorf("%w: commit is not 40 lowercase hex characters", ErrFormat)
	}
	if _, err := time.Parse(time.RFC3339, date); err != nil || !strings.HasSuffix(date, "Z") {
		return fmt.Errorf("%w: date is not RFC 3339 UTC", ErrFormat)
	}
	return nil
}

func (l *lineWriter) write(v any, what string) error {
	line, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("cve: encode %s: %w", what, err)
	}
	if len(line) > MaxRecordBytes {
		return fmt.Errorf("%w: output record for %s is longer than %d bytes", ErrLimit, what, MaxRecordBytes)
	}
	l.total += int64(len(line)) + 1
	if l.total > maxBundleBytes {
		return fmt.Errorf("%w: bundle is larger than %d bytes", ErrLimit, maxBundleBytes)
	}
	if _, err := l.w.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("cve: write bundle: %w", oserr.Inner(err))
	}
	return nil
}
