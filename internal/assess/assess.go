// Package assess runs a read-only assessment of one Velociraptor offline
// collection: it stores the zip, reads the stored copy, checks the host's
// identity, parses the Fiach artifact's hits, turns them into findings and
// builds the report. It takes no action on any host.
package assess

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/oit-cyber/fiach/internal/asset"
	"github.com/oit-cyber/fiach/internal/detect"
	"github.com/oit-cyber/fiach/internal/evidence"
	"github.com/oit-cyber/fiach/internal/ingest/velociraptor"
	"github.com/oit-cyber/fiach/internal/report"
)

// Artifact is the Fiach collection artifact that assess reads.
const Artifact = "Custom.Fiach.YaraHits"

// GapParseStopped is a gap that assess adds: the parser met too many bad
// rows and stopped, so it never read the rows after them.
const GapParseStopped = "the parser stopped after too many rejected rows: later rows were not read"

// ReasonOtherHost rejects a row whose Fqdn is not the collection's own.
const ReasonOtherHost = "assess: row Fqdn differs from client_info.json"

// rulesParam is the artifact parameter that holds the YARA rules text.
const rulesParam = "Rules"

// Config is what one assessment needs besides the zip.
type Config struct {
	// Store keeps the zip and its results file, read-only, by SHA-256.
	Store     *evidence.Store
	Inventory *asset.Inventory
	// AssetID is the asset the responder says the zip came from. The zip
	// must confirm it: see asset.VerifyCollection.
	AssetID string
	// CollectorSHA256 names the collector binary that made the zip.
	CollectorSHA256 string
	Confidence      detect.RuleConfidence
	Limits          velociraptor.CollectionLimits
	// Now is the report time. The caller passes it, so a run can be replayed.
	Now         time.Time
	ToolVersion string
}

// Analysis is the result of one assessment: the report and the data that
// the report was built from.
type Analysis struct {
	Report    report.Report
	Findings  []detect.Finding
	Host      asset.Asset
	ZipSHA256 string
}

// Run assesses the zip that r holds. It stores the zip first and reads only
// the stored copy, so the report's hash names the bytes that were analysed.
// A zip that breaks the collection rules fails whole; a bad row in a good
// zip is listed in the report and makes it incomplete.
func Run(r io.Reader, cfg Config) (report.Report, error) {
	a, err := Analyse(r, cfg)
	return a.Report, err
}

// Analyse does the work of Run and also returns the findings, the host asset
// and the zip hash, so a caller can act on what the report describes.
func Analyse(r io.Reader, cfg Config) (Analysis, error) {
	if err := cfg.check(); err != nil {
		return Analysis{}, err
	}
	zipIn, err := cfg.Store.Put(r, cfg.CollectorSHA256)
	if err != nil {
		return Analysis{}, fmt.Errorf("assess: store zip: %w", err)
	}
	c, err := readStored(cfg, zipIn)
	if err != nil {
		return Analysis{}, err
	}

	hostKey := asset.CollectionHostKey(zipIn.SHA256)
	host := cfg.Inventory.VerifyCollection(hostKey, cfg.AssetID, asset.Observed{
		Hostname: c.Host.Hostname, Fqdn: c.Host.Fqdn, HostID: c.Host.HostID,
	})

	hits, rejected, stopped, err := parseHits(cfg, c, hostKey)
	if err != nil {
		return Analysis{}, err
	}
	gaps := c.Gaps()
	if stopped {
		gaps = append(gaps, GapParseStopped)
	}
	findings, err := detect.FromYARAHits(hits, cfg.Confidence, c.CreatedAt)
	if err != nil {
		return Analysis{}, fmt.Errorf("assess: findings: %w", err)
	}

	rep, err := report.Build(report.Input{
		GeneratedAt:     cfg.Now,
		ToolVersion:     cfg.ToolVersion,
		ZipSHA256:       zipIn.SHA256,
		ZipBytes:        zipIn.Size,
		CollectorSHA256: cfg.CollectorSHA256,
		SessionID:       c.SessionID,
		Observed:        c.Host,
		Host:            host,
		Gaps:            gaps,
		Results:         c.Results,
		RuleSet:         c.Params[Artifact][rulesParam],
		NotAnalysed:     c.Unread,
		Findings:        findings,
		Rejected:        rejected,
	})
	if err != nil {
		return Analysis{}, err
	}
	return Analysis{Report: rep, Findings: findings, Host: host, ZipSHA256: zipIn.SHA256}, nil
}

func (cfg Config) check() error {
	switch {
	case cfg.Store == nil:
		return errors.New("assess: no evidence store")
	case cfg.Inventory == nil:
		return errors.New("assess: no inventory")
	case cfg.AssetID == "":
		return errors.New("assess: no asset ID")
	case cfg.Now.IsZero():
		return errors.New("assess: no report time")
	}
	return nil
}

// readStored reads the collection from the store's checked copy.
func readStored(cfg Config, in evidence.Input) (_ *velociraptor.Collection, err error) {
	f, err := cfg.Store.OpenInput(in.SHA256)
	if err != nil {
		return nil, fmt.Errorf("assess: open stored zip: %w", err)
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("assess: close stored zip: %w", closeErr)
		}
	}()
	c, err := velociraptor.ReadCollection(f, in.Size, []string{Artifact}, cfg.Limits)
	if err != nil {
		return nil, fmt.Errorf("assess: %w", err)
	}
	return c, nil
}

// parseHits stores the artifact's results file and parses its rows. The
// file is stored on its own so that each finding's evidence reference reads
// back from the store; the report ties it to the zip by its hash.
// stopped is true when the parse ended early on too many rejected rows.
func parseHits(cfg Config, c *velociraptor.Collection, hostKey string) (hits []velociraptor.Hit, rejected []report.RejectedRow, stopped bool, err error) {
	art, ok := c.Results[Artifact]
	if !ok {
		return nil, nil, false, nil // the report names the missing file as a gap
	}
	in, err := cfg.Store.Put(bytes.NewReader(art.Raw), cfg.CollectorSHA256)
	if err != nil {
		return nil, nil, false, fmt.Errorf("assess: store results: %w", err)
	}
	// Rows is Raw without the end row, so offsets in Rows are offsets in
	// the stored file.
	rej, err := velociraptor.ParseCollection(bytes.NewReader(art.Rows), in, hostKey, func(h velociraptor.Hit) error {
		hits = append(hits, h)
		return nil
	})
	// Too many rejections stops the parse but not the report: the rows
	// seen so far are listed, and the caller adds GapParseStopped.
	stopped = errors.Is(err, velociraptor.ErrTooManyRejections)
	if err != nil && !stopped {
		return nil, nil, false, fmt.Errorf("assess: parse results: %w", err)
	}
	rejected = make([]report.RejectedRow, 0, len(rej))
	for _, x := range rej {
		rejected = append(rejected, report.RejectedRow{Artifact: Artifact, Line: x.Line, Offset: x.Offset, Reason: x.Err.Error()})
	}
	// One offline collection comes from one host. A row that names another
	// FQDN was added or merged in: reject it, so it shows in the report and
	// cannot become a finding against this host.
	kept := hits[:0]
	for _, h := range hits {
		if h.FQDN != c.Host.Fqdn {
			rejected = append(rejected, report.RejectedRow{Artifact: Artifact, Line: h.Ref.Line, Offset: h.Ref.Offset, Reason: ReasonOtherHost})
			continue
		}
		kept = append(kept, h)
	}
	slices.SortFunc(rejected, func(a, b report.RejectedRow) int { return cmp.Compare(a.Line, b.Line) })
	return kept, rejected, stopped, nil
}
