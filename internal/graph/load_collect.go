package graph

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dd0wney/graphdb/pkg/storage"

	"github.com/oit-cyber/fiach/internal/assess"
	"github.com/oit-cyber/fiach/internal/asset"
	"github.com/oit-cyber/fiach/internal/detect"
	"github.com/oit-cyber/fiach/internal/evidence"
	"github.com/oit-cyber/fiach/internal/ingest/velociraptor"
	"github.com/oit-cyber/fiach/internal/report"
)

// readStored reads the collection from the store's checked copy of the zip
// and returns the collector hash that the store recorded for it.
func (l *loader) readStored(sha string) (_ *velociraptor.Collection, collector string, err error) {
	f, err := l.in.Store.OpenInput(sha)
	if err != nil {
		return nil, "", fmt.Errorf("open stored zip: %w", err)
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil && err == nil {
			err = errors.New("close stored zip failed")
		}
	}()
	st, err := f.Stat()
	if err != nil {
		return nil, "", fmt.Errorf("stat stored zip: %w", err)
	}
	if collector, err = l.in.Store.Collector(sha); err != nil {
		return nil, "", fmt.Errorf("read collector hash: %w", err)
	}
	wanted := []string{artifactConnections, artifactLogons, artifactSoftware, artifactYaraHits}
	c, err := velociraptor.ReadCollection(f, st.Size(), wanted, l.in.Limits)
	if err != nil {
		return nil, "", err
	}
	return c, collector, nil
}

// artifactRun is the result of parsing one artifact of one collection.
type artifactRun struct {
	in       evidence.Input
	rows     int
	rejected []report.RejectedRow
	stopped  bool // the parser met too many bad rows and stopped
	present  bool
}

// parseArtifact stores the artifact's results file and parses its rows. The
// file is stored first, so that each row's evidence reference reads back from
// the store. A parse that stops on too many rejected rows is not an error:
// the caller adds a gap.
func parseArtifact[T any](
	l *loader, c *velociraptor.Collection, collector, name, hostKey string,
	parse func(io.Reader, evidence.Input, string, func(T) error) ([]velociraptor.Rejection, error),
	emit func(T),
) (artifactRun, error) {
	art, ok := c.Results[name]
	if !ok {
		return artifactRun{}, nil
	}
	in, err := l.in.Store.Put(bytes.NewReader(art.Raw), collector)
	if err != nil {
		return artifactRun{}, fmt.Errorf("store %s results: %w", name, err)
	}
	run := artifactRun{in: in, present: true}
	// Rows is Raw without the end row, so an offset in Rows is an offset in
	// the stored file.
	rej, err := parse(bytes.NewReader(art.Rows), in, hostKey, func(row T) error {
		run.rows++
		emit(row)
		return nil
	})
	run.stopped = errors.Is(err, velociraptor.ErrTooManyRejections)
	if err != nil && !run.stopped {
		return artifactRun{}, fmt.Errorf("parse %s: %w", name, err)
	}
	for _, x := range rej {
		run.rejected = append(run.rejected, report.RejectedRow{Artifact: name, Line: x.Line, Offset: x.Offset, Reason: x.Err.Error()})
	}
	return run, nil
}

// skipPeer reports whether a remote address gives no edge: it names this
// machine or its link, not another host.
func skipPeer(a netip.Addr) bool {
	return a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() || a.IsUnspecified()
}

func isListener(c velociraptor.Connection) bool {
	return strings.EqualFold(c.State, "LISTEN") || c.Remote.Addr().IsUnspecified()
}

func portKey(proto string, port uint16) string { return proto + "/" + strconv.Itoa(int(port)) }

// collectionState is what the artifact handlers share for one collection.
type collectionState struct {
	collKey string
	host    nodeID
	at      time.Time
}

// addCollection reads one zip into the plan.
func (l *loader) addCollection(i int, ref CollectionRef) error {
	c, collector, err := l.readStored(ref.ZipSHA256)
	if err != nil {
		return l.fail(i, err)
	}
	hostKey := asset.CollectionHostKey(ref.ZipSHA256)
	verifiedAsset := l.in.Inventory.VerifyCollection(hostKey, ref.AssetID, asset.Observed{
		Hostname: c.Host.Hostname, Fqdn: c.Host.Fqdn, HostID: c.Host.HostID,
	})
	st := collectionState{collKey: Key(LabelCollection, ref.ZipSHA256), at: c.CreatedAt}
	verified := verifiedAsset.Verified
	hostAssetID := ref.AssetID
	if verified {
		st.host = l.assetHost(verifiedAsset)
	} else {
		st.host = l.unverifiedHost(ref.ZipSHA256, ref.AssetID)
	}
	collNode := nodeID{LabelCollection, st.collKey}
	l.p.plainEdge(EdgeFromCollection, st.host, collNode, nil)

	var runs []artifactRun
	run := func(r artifactRun, err error) error {
		if err != nil {
			return l.fail(i, err)
		}
		runs = append(runs, r)
		return nil
	}

	listeners := map[string]bool{}
	// The connections are read twice: the first pass finds the listening
	// ports, which decide the direction of every other row.
	if _, err := parseArtifact(l, c, collector, artifactConnections, hostKey, velociraptor.ParseConnections, func(cn velociraptor.Connection) {
		if isListener(cn) {
			listeners[portKey(cn.Proto, cn.Local.Port())] = true
		}
	}); err != nil {
		return l.fail(i, err)
	}
	connRun, err := parseArtifact(l, c, collector, artifactConnections, hostKey, velociraptor.ParseConnections, func(cn velociraptor.Connection) {
		l.addFlow(st, cn, listeners)
	})
	if err := run(connRun, err); err != nil {
		return err
	}
	logonRun, err := parseArtifact(l, c, collector, artifactLogons, hostKey, velociraptor.ParseLogons, func(lg velociraptor.Logon) {
		l.addLogon(st, lg)
	})
	if err := run(logonRun, err); err != nil {
		return err
	}
	softRun, err := parseArtifact(l, c, collector, artifactSoftware, hostKey, velociraptor.ParseSoftware, func(sw velociraptor.Software) {
		l.addInstalled(st, sw)
	})
	if err := run(softRun, err); err != nil {
		return err
	}
	findingIDs, yaraRun, err := l.findings(c, collector, hostKey)
	if err := run(yaraRun, err); err != nil {
		return err
	}

	gaps := c.Gaps()
	rejected := 0
	for _, r := range runs {
		rejected += len(r.rejected)
		l.sum.Rejected = append(l.sum.Rejected, r.rejected...)
		if r.stopped {
			gaps = append(gaps, assess.GapParseStopped)
		}
	}
	if rejected > 0 {
		gaps = append(gaps, gapRowsRejected)
	}
	if gaps == nil {
		gaps = []string{}
	}
	cov := HostCoverage{
		HostKey: st.host.key, AssetID: hostAssetID, Verified: verified,
		Complete:    verified && len(gaps) == 0,
		Connections: connRun.rows > 0, Logons: logonRun.rows > 0, Software: softRun.rows > 0,
		Gaps: gaps,
	}
	l.sum.Coverage = append(l.sum.Coverage, cov)
	if findingIDs == nil {
		findingIDs = []string{}
	}
	l.p.collections = append(l.p.collections, &collectionPlan{
		key: st.collKey,
		props: map[string]storage.Value{
			"zip_sha256": storage.StringValue(ref.ZipSHA256),
			"claimed_id": storage.StringValue(ref.AssetID),
			"host":       storage.StringValue(st.host.key),
			"created_at": storage.TimestampValue(c.CreatedAt),
			// The failed identity checks, so that a View can derive the
			// contradiction of the claimed asset (see View.contradictions).
			"mismatches": mustList(nonNil(slices.Sorted(slices.Values(verifiedAsset.Mismatches)))),
		},
		host: st.host,
		coverage: map[string]storage.Value{
			"verified":        storage.BoolValue(verified),
			"complete":        storage.BoolValue(cov.Complete),
			"has_connections": storage.BoolValue(cov.Connections),
			"has_logons":      storage.BoolValue(cov.Logons),
			"has_software":    storage.BoolValue(cov.Software),
			"gaps":            mustList(gaps),
			"finding_ids":     mustList(findingIDs),
		},
	})
	return nil
}

// addFlow adds the edge of one connection row. A LISTEN row gives none. A row
// on a port that this host listens on is a flow from the peer to this host.
// Any other row is a flow from this host to the peer.
func (l *loader) addFlow(st collectionState, cn velociraptor.Connection, listeners map[string]bool) {
	// A LISTEN row is no flow and is not a skipped peer. Any other row with
	// no usable remote address (an unspecified one) reaches skipPeer below
	// and is counted.
	if strings.EqualFold(cn.State, "LISTEN") {
		return
	}
	remote := cn.Remote.Addr().Unmap()
	if skipPeer(remote) {
		l.sum.SkippedPeers++
		return
	}
	peer := l.peerHost(remote)
	if peer == st.host {
		l.sum.SkippedPeers++
		return
	}
	from, to, port := st.host, peer, cn.Remote.Port()
	if listeners[portKey(cn.Proto, cn.Local.Port())] {
		from, to, port = peer, st.host, cn.Local.Port()
	}
	part := l.p.part(EdgeFlowsTo, from, to, st.collKey)
	part.service(portKey(cn.Proto, port), st.at, cn.Process)
	part.addRef(cn.Ref)
}

// addLogon adds the Account, its LOGGED_ON edge, and, when the event names a
// source address, the REMOTE_LOGON edge.
func (l *loader) addLogon(st collectionState, lg velociraptor.Logon) {
	acctKey := Key(LabelAccount, lg.Domain, lg.Account, lg.SID)
	acct := l.p.node(LabelAccount, acctKey, map[string]storage.Value{
		"name": storage.StringValue(lg.Account), "domain": storage.StringValue(lg.Domain), "sid": storage.StringValue(lg.SID),
	})
	on := l.p.part(EdgeLoggedOn, acct, st.host, st.collKey)
	on.logon(acctKey, lg.Time, lg.LogonType)
	on.addRef(lg.Ref)

	if !lg.Source.IsValid() {
		return
	}
	src := lg.Source.Unmap()
	if skipPeer(src) {
		l.sum.SkippedPeers++
		return
	}
	peer := l.peerHost(src)
	if peer == st.host {
		l.sum.SkippedPeers++
		return
	}
	remote := l.p.part(EdgeRemoteLogon, peer, st.host, st.collKey)
	remote.logon(acctKey, lg.Time, lg.LogonType)
	remote.addRef(lg.Ref)
}

// addInstalled adds one Software node and its INSTALLED edge.
func (l *loader) addInstalled(st collectionState, sw velociraptor.Software) {
	node := l.softwareNode(sw.Source, sw.Publisher, sw.Name, sw.Version)
	l.p.part(EdgeInstalled, st.host, node, st.collKey).addRef(sw.Ref)
}

// findings parses the YARA hits and returns the IDs of the findings that they
// make. A row that names another FQDN is rejected, as assess does: one
// offline collection comes from one host.
func (l *loader) findings(c *velociraptor.Collection, collector, hostKey string) ([]string, artifactRun, error) {
	var hits []velociraptor.Hit
	run, err := parseArtifact(l, c, collector, artifactYaraHits, hostKey, velociraptor.ParseCollection, func(h velociraptor.Hit) {
		hits = append(hits, h)
	})
	if err != nil {
		return nil, run, err
	}
	kept := hits[:0]
	for _, h := range hits {
		if h.FQDN != c.Host.Fqdn {
			run.rejected = append(run.rejected, report.RejectedRow{Artifact: artifactYaraHits, Line: h.Ref.Line, Offset: h.Ref.Offset, Reason: assess.ReasonOtherHost})
			continue
		}
		kept = append(kept, h)
	}
	// A finding needs no rule confidence here: the graph records that a host
	// has a finding, and policy still decides on the rule's confidence.
	found, err := detect.FromYARAHits(kept, detect.RuleConfidence{}, c.CreatedAt)
	if err != nil {
		return nil, run, fmt.Errorf("findings: %w", err)
	}
	ids := make([]string, len(found))
	for i, f := range found {
		ids[i] = f.ID
	}
	slices.Sort(ids)
	return ids, run, nil
}
