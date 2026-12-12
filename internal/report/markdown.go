package report

import (
	"fmt"
	"strings"
	"time"
)

// Markdown returns the report for people. Text that came from the
// collection appears only through code; the rest is fixed text, hashes and
// numbers. Hostile fields are list items, never table cells, because a pipe
// in a name would split a cell.
func (r Report) Markdown() []byte {
	var b strings.Builder
	p := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }

	p("# Fiach assessment")
	p("")
	p("**Result:** %s", r.Result)
	p("")
	p("**Actions taken:** %s", r.Actions)
	p("")
	p("Report format %s, generated %s by Fiach %s.", r.Format, r.GeneratedAt.Format(time.RFC3339), code(r.ToolVersion))

	r.markdownHost(p)
	r.markdownCollection(p)
	r.markdownFindings(p)
	r.markdownRejected(p)

	p("")
	p("## Coverage")
	p("")
	for _, c := range r.Coverage {
		p("- %s", text(c))
	}
	return []byte(b.String())
}

type printer func(format string, a ...any)

func (r Report) markdownHost(p printer) {
	h := r.Host
	p("")
	p("## Host")
	p("")
	p("- Host key: %s", code(h.HostKey))
	if h.Verified {
		p("- Identity: verified as asset %s. Hostname, FQDN and HostID match the inventory.", code(h.AssetID))
		p("- Class: %s. Critical: %s. In scope: %s.", h.Class, yesNo(h.Critical), yesNo(h.InScope))
	} else {
		p("- Identity: **UNVERIFIED**. Claimed asset: %s.", code(h.ClaimedID))
		for _, m := range h.Mismatches {
			p("  - %s", text(m))
		}
		p("- Fiach treats this host as OT and out of scope, and refuses every action on it.")
		p("- To enrol it: check the machine, then put its HostID in the inventory row of the asset.")
	}
	o := h.Observed
	p("- Observed by the collector (written by the host itself):")
	p("  - Hostname: %s", code(o.Hostname))
	p("  - FQDN: %s", code(o.Fqdn))
	p("  - HostID: %s", code(o.HostID))
	p("  - OS: %s", code(o.OS))
	p("  - Administrator rights: %s", yesNo(o.IsAdmin))
}

func (r Report) markdownCollection(p printer) {
	c := r.Collection
	p("")
	p("## Collection")
	p("")
	p("- Zip SHA-256: %s (%d bytes)", c.ZipSHA256, c.ZipBytes)
	p("- Collector SHA-256: %s", c.CollectorSHA256)
	p("- Session ID: %s", code(c.SessionID))
	ruleSet := c.RuleSetSHA256
	if ruleSet == "" {
		ruleSet = "unknown"
	}
	p("- YARA rule set SHA-256: %s", ruleSet)
	p("- Complete: %s", yesNo(c.Complete))
	for _, g := range c.Gaps {
		p("  - Gap: %s", text(g))
	}
	if len(c.Results) == 0 {
		p("- Results files: none")
	} else {
		p("- Results files:")
	}
	for _, f := range c.Results {
		p("  - %s: SHA-256 %s, bytes: %d, rows: %d, end row: %s", code(f.Artifact), f.SHA256, f.Bytes, f.Rows, yesNo(f.Ended))
	}
	if len(c.NotAnalysed) > 0 {
		p("- Results files not analysed by this version (their rows were counted, not read):")
		for _, name := range c.NotAnalysed {
			p("  - %s", code(name))
		}
	}
}

func (r Report) markdownFindings(p printer) {
	p("")
	p("## Findings")
	if len(r.Findings) == 0 {
		p("")
		p("None.")
		return
	}
	for i, f := range r.Findings {
		p("")
		p("### Finding %d", i+1)
		p("")
		p("- ID: %s", f.ID)
		switch f.Target.Kind {
		case "process":
			p("- Target: process %d, started %s", f.Target.PID, f.Target.ProcessStart.Format(time.RFC3339Nano))
		default:
			p("- Target: file %s", code(f.Target.FilePath))
			p("  - File SHA-256: %s", f.Target.FileSHA256)
		}
		for _, rule := range f.Rules {
			p("- Rule: %s", code(rule))
		}
		p("- Confidence: %d", f.Confidence)
		p("- Evidence SHA-256: %s", f.EvidenceSHA256)
		p("- Rule set SHA-256: %s", f.RuleSetSHA256)
		p("- Observed at: %s", f.ObservedAt.Format(time.RFC3339))
		for _, rec := range f.Records {
			p("- Record: line %d, offset %d, length %d in results file %s, record SHA-256 %s",
				rec.Line, rec.Offset, rec.Length, rec.ResultsSHA256, rec.SHA256)
		}
	}
}

func (r Report) markdownRejected(p printer) {
	if len(r.Rejected) == 0 {
		return
	}
	p("")
	p("## Rejected rows")
	p("")
	for _, x := range r.Rejected {
		p("- %s line %d, byte %d: %s", code(x.Artifact), x.Line, x.Offset, code(x.Reason))
	}
}

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}
