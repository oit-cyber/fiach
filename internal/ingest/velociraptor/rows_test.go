package velociraptor

import (
	"bytes"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/oit-cyber/fiach/internal/evidence"
)

const (
	rowsHost = "host:rows-test"

	goodConn     = `{"Proto":"tcp","LocalIP":"10.0.0.5","LocalPort":443,"RemoteIP":"10.0.0.9","RemotePort":50000,"State":"ESTABLISHED","Pid":812,"Process":"exampled"}`
	goodListener = `{"Proto":"tcp","LocalIP":"::","LocalPort":22,"RemoteIP":"::","RemotePort":0,"State":"LISTEN","Pid":0,"Process":""}`
	goodLogon    = `{"Account":"alice","Domain":"EXAMPLE","SID":"S-1-5-21-1","LogonType":10,"SourceIP":"192.0.2.7","Time":"2026-12-10T22:14:05Z","EventID":4624}`
	goodSoftware = `{"Source":"debian","Publisher":"","Name":"exampled","Version":"1.2.3-1"}`
)

func parseConns(data []byte) ([]Connection, []Rejection, error) {
	var out []Connection
	rej, err := ParseConnections(bytes.NewReader(data), testInput, rowsHost, func(c Connection) error {
		out = append(out, c)
		return nil
	})
	return out, rej, err
}

func parseLogons(data []byte) ([]Logon, []Rejection, error) {
	var out []Logon
	rej, err := ParseLogons(bytes.NewReader(data), testInput, rowsHost, func(l Logon) error {
		out = append(out, l)
		return nil
	})
	return out, rej, err
}

func parseSoftware(data []byte) ([]Software, []Rejection, error) {
	var out []Software
	rej, err := ParseSoftware(bytes.NewReader(data), testInput, rowsHost, func(s Software) error {
		out = append(out, s)
		return nil
	})
	return out, rej, err
}

// rowParser hides the row type so one table drives all three parsers. It
// returns the Refs of the accepted rows.
type rowParser func(data []byte) ([]evidence.Ref, []Rejection, error)

func connRefs(data []byte) ([]evidence.Ref, []Rejection, error) {
	rows, rej, err := parseConns(data)
	var refs []evidence.Ref
	for _, r := range rows {
		refs = append(refs, r.Ref)
	}
	return refs, rej, err
}

func logonRefs(data []byte) ([]evidence.Ref, []Rejection, error) {
	rows, rej, err := parseLogons(data)
	var refs []evidence.Ref
	for _, r := range rows {
		refs = append(refs, r.Ref)
	}
	return refs, rej, err
}

func softwareRefs(data []byte) ([]evidence.Ref, []Rejection, error) {
	rows, rej, err := parseSoftware(data)
	var refs []evidence.Ref
	for _, r := range rows {
		refs = append(refs, r.Ref)
	}
	return refs, rej, err
}

var rowParsers = map[string]struct {
	parse rowParser
	good  string
}{
	"connections": {connRefs, goodConn},
	"logons":      {logonRefs, goodLogon},
	"software":    {softwareRefs, goodSoftware},
}

func rep(line, old, repl string) string {
	if !strings.Contains(line, old) {
		panic("test bug: " + old + " not in " + line)
	}
	return strings.Replace(line, old, repl, 1)
}

// rejectCases drives a parser: each line must be rejected whole, and the good
// line after it must still be accepted.
func runRejects(t *testing.T, name string, cases map[string]string) {
	t.Helper()
	p := rowParsers[name]
	for caseName, bad := range cases {
		t.Run(caseName, func(t *testing.T) {
			refs, rej, err := p.parse([]byte(bad + "\n" + p.good + "\n"))
			if err != nil {
				t.Fatal(err)
			}
			if len(rej) != 1 || rej[0].Line != 1 || rej[0].Offset != 0 || !errors.Is(rej[0].Err, ErrInvalidRow) {
				t.Fatalf("rejections = %+v, want one invalid row on line 1", rej)
			}
			if len(refs) != 1 || refs[0].Line != 2 {
				t.Fatalf("accepted refs = %+v, want only line 2", refs)
			}
		})
	}
}

func TestParseConnections_Accepts(t *testing.T) {
	data := goodConn + "\n" + goodListener + "\n" +
		rep(goodListener, `"RemoteIP":"::"`, `"RemoteIP":"0.0.0.0"`) + "\n" +
		rep(goodConn, `"10.0.0.9"`, `"::ffff:10.0.0.9"`) + "\n"
	rows, rej, err := parseConns([]byte(data))
	if err != nil || len(rej) != 0 || len(rows) != 4 {
		t.Fatalf("rows=%d rej=%+v err=%v", len(rows), rej, err)
	}
	c := rows[0]
	if c.HostKey != rowsHost || c.Proto != "tcp" || c.State != "ESTABLISHED" || c.Pid != 812 || c.Process != "exampled" ||
		c.Local != netip.MustParseAddrPort("10.0.0.5:443") || c.Remote != netip.MustParseAddrPort("10.0.0.9:50000") {
		t.Errorf("row 0 = %+v", c)
	}
	// A listener has Pid 0, an empty process and remote port 0.
	if l := rows[1]; l.Pid != 0 || l.Process != "" || l.Remote.Port() != 0 || l.Remote.Addr() != netip.IPv6Unspecified() {
		t.Errorf("listener = %+v", l)
	}
	if rows[2].Remote.Addr() != netip.IPv4Unspecified() {
		t.Errorf("0.0.0.0 remote = %v", rows[2].Remote)
	}
	// An IPv4-mapped address is unmapped.
	if got := rows[3].Remote.Addr(); !got.Is4() || got != netip.MustParseAddr("10.0.0.9") {
		t.Errorf("mapped remote = %v, want 10.0.0.9", got)
	}
}

func TestParseConnections_Rejects(t *testing.T) {
	runRejects(t, "connections", map[string]string{
		"unknown member":            rep(goodConn, `"Pid":812`, `"Pid":812,"Extra":1`),
		"missing Proto":             rep(goodConn, `"Proto":"tcp",`, ``),
		"missing Process":           rep(goodConn, `,"Process":"exampled"`, ``),
		"missing Pid":               rep(goodConn, `"Pid":812,`, ``),
		"null State":                rep(goodConn, `"ESTABLISHED"`, `null`),
		"Pid wrong type":            rep(goodConn, `"Pid":812`, `"Pid":"812"`),
		"Process wrong type":        rep(goodConn, `"exampled"`, `7`),
		"negative Pid":              rep(goodConn, `"Pid":812`, `"Pid":-1`),
		"fractional port":           rep(goodConn, `"LocalPort":443`, `"LocalPort":4.5`),
		"proto icmp":                rep(goodConn, `"tcp"`, `"icmp"`),
		"proto upper case":          rep(goodConn, `"tcp"`, `"TCP"`),
		"local port 0":              rep(goodConn, `"LocalPort":443`, `"LocalPort":0`),
		"local port 65536":          rep(goodConn, `"LocalPort":443`, `"LocalPort":65536`),
		"remote port 65536":         rep(goodConn, `"RemotePort":50000`, `"RemotePort":65536`),
		"remote port 0 on a peer":   rep(goodConn, `"RemotePort":50000`, `"RemotePort":0`),
		"remote port negative":      rep(goodConn, `"RemotePort":50000`, `"RemotePort":-1`),
		"bad local IP":              rep(goodConn, `"10.0.0.5"`, `"10.0.0.256"`),
		"empty remote IP":           rep(goodConn, `"10.0.0.9"`, `""`),
		"zoned IP":                  rep(goodConn, `"10.0.0.9"`, `"fe80::1%eth0"`),
		"State over 32 bytes":       rep(goodConn, `"ESTABLISHED"`, `"`+strings.Repeat("S", 33)+`"`),
		"Process over 1024 bytes":   rep(goodConn, `"exampled"`, `"`+strings.Repeat("p", 1025)+`"`),
		"duplicate member":          rep(goodConn, `"Pid":812`, `"Pid":812,"Pid":813`),
		"member in another case":    rep(goodConn, `"Pid"`, `"pid"`),
		"invalid UTF-8":             rep(goodConn, `"exampled"`, "\"\xff\""),
		"not an object":             `[1,2]`,
		"end row inside the stream": `{"FiachEnd":"fiach.end.v1"}`,
	})
}

func TestParseConnections_BoundaryValuesAccepted(t *testing.T) {
	line := rep(rep(goodConn, `"LocalPort":443`, `"LocalPort":65535`), `"RemotePort":50000`, `"RemotePort":1`)
	line = rep(line, `"ESTABLISHED"`, `"`+strings.Repeat("S", 32)+`"`)
	line = rep(line, `"exampled"`, `"`+strings.Repeat("p", 1024)+`"`)
	rows, rej, err := parseConns([]byte(line + "\n"))
	if err != nil || len(rej) != 0 || len(rows) != 1 {
		t.Fatalf("rows=%d rej=%+v err=%v", len(rows), rej, err)
	}
}

func TestParseLogons_Accepts(t *testing.T) {
	linux := `{"Account":"bob","Domain":"","SID":"","LogonType":0,"SourceIP":"","Time":"2026-12-10T22:14:05.5Z","EventID":0}`
	data := goodLogon + "\n" + linux + "\n"
	rows, rej, err := parseLogons([]byte(data))
	if err != nil || len(rej) != 0 || len(rows) != 2 {
		t.Fatalf("rows=%d rej=%+v err=%v", len(rows), rej, err)
	}
	l := rows[0]
	want := time.Date(2026, 12, 10, 22, 14, 5, 0, time.UTC)
	if l.HostKey != rowsHost || l.Account != "alice" || l.Domain != "EXAMPLE" || l.SID != "S-1-5-21-1" ||
		l.LogonType != 10 || l.EventID != 4624 || l.Source != netip.MustParseAddr("192.0.2.7") || !l.Time.Equal(want) || l.Time.Location() != time.UTC {
		t.Errorf("row 0 = %+v", l)
	}
	// An empty SourceIP is the zero address, not a rejection.
	if b := rows[1]; b.Source.IsValid() || b.Source != (netip.Addr{}) || b.Domain != "" || b.SID != "" || b.LogonType != 0 || b.EventID != 0 {
		t.Errorf("linux row = %+v", b)
	}
	// Positive control: a non-empty SourceIP is a valid address.
	if !rows[0].Source.IsValid() {
		t.Error("control: Source of row 0 should be valid")
	}
}

func TestParseLogons_Rejects(t *testing.T) {
	runRejects(t, "logons", map[string]string{
		"unknown member":      rep(goodLogon, `"EventID":4624`, `"EventID":4624,"Extra":1`),
		"missing Account":     rep(goodLogon, `"Account":"alice",`, ``),
		"missing SourceIP":    rep(goodLogon, `"SourceIP":"192.0.2.7",`, ``),
		"missing Time":        rep(goodLogon, `"Time":"2026-12-10T22:14:05Z",`, ``),
		"null SID":            rep(goodLogon, `"S-1-5-21-1"`, `null`),
		"LogonType string":    rep(goodLogon, `"LogonType":10`, `"LogonType":"10"`),
		"EventID negative":    rep(goodLogon, `"EventID":4624`, `"EventID":-1`),
		"empty Account":       rep(goodLogon, `"alice"`, `""`),
		"bad SourceIP":        rep(goodLogon, `"192.0.2.7"`, `"192.0.2.256"`),
		"dash SourceIP":       rep(goodLogon, `"192.0.2.7"`, `"-"`),
		"zoned SourceIP":      rep(goodLogon, `"192.0.2.7"`, `"fe80::1%eth0"`),
		"Time not RFC 3339":   rep(goodLogon, `2026-12-10T22:14:05Z`, `10 Dec 2026`),
		"Time with offset":    rep(goodLogon, `2026-12-10T22:14:05Z`, `2026-12-10T22:14:05+10:00`),
		"Time offset zero":    rep(goodLogon, `2026-12-10T22:14:05Z`, `2026-12-10T22:14:05+00:00`),
		"Time before 1970":    rep(goodLogon, `2026-12-10T22:14:05Z`, `1969-12-31T23:59:59Z`),
		"Time past 2200":      rep(goodLogon, `2026-12-10T22:14:05Z`, `2201-01-01T00:00:00Z`),
		"Account over 1024":   rep(goodLogon, `"alice"`, `"`+strings.Repeat("a", 1025)+`"`),
		"Domain over 1024":    rep(goodLogon, `"EXAMPLE"`, `"`+strings.Repeat("d", 1025)+`"`),
		"SID over 1024":       rep(goodLogon, `"S-1-5-21-1"`, `"`+strings.Repeat("s", 1025)+`"`),
		"duplicate member":    rep(goodLogon, `"EventID":4624`, `"EventID":4624,"EventID":4625`),
		"trailing data":       goodLogon + ` {}`,
		"Account wrong type":  rep(goodLogon, `"alice"`, `{"a":1}`),
		"LogonType fractions": rep(goodLogon, `"LogonType":10`, `"LogonType":1.5`),
	})
}

func TestParseSoftware_Accepts(t *testing.T) {
	data := goodSoftware + "\n" +
		`{"Source":"windows.programs","Publisher":"Example Controls","Name":"Example Studio","Version":""}` + "\n" +
		`{"Source":"rhel","Publisher":"","Name":"exampled","Version":"2019 R2"}` + "\n"
	rows, rej, err := parseSoftware([]byte(data))
	if err != nil || len(rej) != 0 || len(rows) != 3 {
		t.Fatalf("rows=%d rej=%+v err=%v", len(rows), rej, err)
	}
	if s := rows[1]; s.HostKey != rowsHost || s.Source != "windows.programs" || s.Publisher != "Example Controls" || s.Name != "Example Studio" || s.Version != "" {
		t.Errorf("row 1 = %+v", s)
	}
	if rows[0].Source != "debian" || rows[2].Source != "rhel" || rows[2].Version != "2019 R2" {
		t.Errorf("rows = %+v", rows)
	}
}

func TestParseSoftware_Rejects(t *testing.T) {
	runRejects(t, "software", map[string]string{
		"unknown member":        rep(goodSoftware, `"Version":"1.2.3-1"`, `"Version":"1.2.3-1","Extra":1`),
		"missing Source":        rep(goodSoftware, `"Source":"debian",`, ``),
		"missing Publisher":     rep(goodSoftware, `"Publisher":"",`, ``),
		"missing Version":       rep(goodSoftware, `,"Version":"1.2.3-1"`, ``),
		"null Name":             rep(goodSoftware, `"exampled"`, `null`),
		"Name wrong type":       rep(goodSoftware, `"exampled"`, `12`),
		"Source other":          rep(goodSoftware, `"debian"`, `"snap"`),
		"Source upper case":     rep(goodSoftware, `"debian"`, `"Debian"`),
		"Source empty":          rep(goodSoftware, `"debian"`, `""`),
		"empty Name":            rep(goodSoftware, `"exampled"`, `""`),
		"Name over 1024":        rep(goodSoftware, `"exampled"`, `"`+strings.Repeat("n", 1025)+`"`),
		"Version over 1024":     rep(goodSoftware, `"1.2.3-1"`, `"`+strings.Repeat("v", 1025)+`"`),
		"Publisher over 1024":   rep(goodSoftware, `"Publisher":""`, `"Publisher":"`+strings.Repeat("p", 1025)+`"`),
		"duplicate member":      rep(goodSoftware, `"Version":"1.2.3-1"`, `"Version":"1","Version":"2"`),
		"syntax error":          `{"Source":"debian"`,
		"member in other case":  rep(goodSoftware, `"Name"`, `"name"`),
		"depth bomb as a value": rep(goodSoftware, `"exampled"`, strings.Repeat("[", 500)),
	})
}

func TestParseSoftware_BoundaryValuesAccepted(t *testing.T) {
	line := rep(goodSoftware, `"exampled"`, `"`+strings.Repeat("n", 1024)+`"`)
	rows, rej, err := parseSoftware([]byte(line + "\n"))
	if err != nil || len(rej) != 0 || len(rows) != 1 {
		t.Fatalf("rows=%d rej=%+v err=%v", len(rows), rej, err)
	}
}

// A path or name from input is evidence: it stays byte-exact, with a
// right-to-left override, a newline escape and shell characters intact.
func TestRows_KeepHostileStringsExact(t *testing.T) {
	const hostile = "a\u202eexe.txt;$(id)`\\n\t\x00"
	enc := "a\\u202eexe.txt;$(id)`\\\\n\\t\\u0000"

	conns, rej, err := parseConns([]byte(rep(goodConn, `"exampled"`, `"`+enc+`"`) + "\n"))
	if err != nil || len(rej) != 0 || len(conns) != 1 || conns[0].Process != hostile {
		t.Fatalf("connection: %+v %+v %v", conns, rej, err)
	}
	sw, rej, err := parseSoftware([]byte(rep(goodSoftware, `"exampled"`, `"`+enc+`"`) + "\n"))
	if err != nil || len(rej) != 0 || len(sw) != 1 || sw[0].Name != hostile {
		t.Fatalf("software: %+v %+v %v", sw, rej, err)
	}
	lg, rej, err := parseLogons([]byte(rep(goodLogon, `"alice"`, `"`+enc+`"`) + "\n"))
	if err != nil || len(rej) != 0 || len(lg) != 1 || lg[0].Account != hostile {
		t.Fatalf("logon: %+v %+v %v", lg, rej, err)
	}
}

func TestRows_CRLFKeepsCarriageReturnInRecord(t *testing.T) {
	for name, p := range rowParsers {
		t.Run(name, func(t *testing.T) {
			// With CR before the newline, JSON accepts it as whitespace and the
			// Ref keeps it: the Ref covers the line bytes exactly.
			data := []byte(p.good + "\r\n")
			refs, rej, err := p.parse(data)
			if err != nil || len(rej) != 0 || len(refs) != 1 {
				t.Fatalf("refs=%+v rej=%+v err=%v", refs, rej, err)
			}
			if got := data[refs[0].Offset : refs[0].Offset+refs[0].Length]; !bytes.HasSuffix(got, []byte("\r")) {
				t.Errorf("record bytes %q lost the carriage return", got)
			}
		})
	}
}

func TestRows_OversizedLineIsRejectedAndSkipped(t *testing.T) {
	for name, p := range rowParsers {
		t.Run(name, func(t *testing.T) {
			big := strings.Repeat("x", MaxLineLen+1)
			refs, rej, err := p.parse([]byte(p.good + "\n" + big + "\n" + p.good + "\n"))
			if err != nil {
				t.Fatal(err)
			}
			if len(rej) != 1 || rej[0].Line != 2 || !errors.Is(rej[0].Err, ErrLineTooLong) {
				t.Fatalf("rejections = %+v", rej)
			}
			if len(refs) != 2 || refs[1].Line != 3 {
				t.Fatalf("refs = %+v, want lines 1 and 3", refs)
			}
		})
	}
}

// Every Ref must read back the exact bytes of its own line from a real store.
func TestRows_RefsPointAtTheirLine(t *testing.T) {
	inputs := map[string]string{
		"connections": goodConn + "\n" + goodListener + "\n",
		"logons":      goodLogon + "\n" + rep(goodLogon, `"alice"`, `"bob"`) + "\n",
		"software":    goodSoftware + "\n" + rep(goodSoftware, `"exampled"`, `"other"`) + "\n",
	}
	for name, text := range inputs {
		t.Run(name, func(t *testing.T) {
			store, err := evidence.Open(t.TempDir(), 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			collector := strings.Repeat("2", 64)
			in, err := store.Put(strings.NewReader(text), collector)
			if err != nil {
				t.Fatal(err)
			}
			var refs []evidence.Ref
			var rej []Rejection
			switch name {
			case "connections":
				rej, err = ParseConnections(strings.NewReader(text), in, rowsHost, func(c Connection) error { refs = append(refs, c.Ref); return nil })
			case "logons":
				rej, err = ParseLogons(strings.NewReader(text), in, rowsHost, func(l Logon) error { refs = append(refs, l.Ref); return nil })
			case "software":
				rej, err = ParseSoftware(strings.NewReader(text), in, rowsHost, func(s Software) error { refs = append(refs, s.Ref); return nil })
			}
			if err != nil || len(rej) != 0 || len(refs) != 2 {
				t.Fatalf("refs=%d rej=%+v err=%v", len(refs), rej, err)
			}
			lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
			for i, r := range refs {
				got, err := store.Read(r)
				if err != nil {
					t.Fatalf("ref %d: Read: %v", i, err)
				}
				if string(got) != lines[i] {
					t.Errorf("ref %d reads %q, want %q", i, got, lines[i])
				}
				if r.Line != int64(i+1) || len(r.SourceIDs) != 1 || r.SourceIDs[0] != rowsHost || r.CollectorSHA256 != collector {
					t.Errorf("ref %d = %+v", i, r)
				}
			}
		})
	}
}

// Rejection errors name the rule, never the input bytes. The positive control
// shows that the marker would be visible if an error did copy it: it is
// emitted in an accepted row, and an error built from that row carries it.
func TestRows_RejectionErrorsDoNotCopyInput(t *testing.T) {
	const marker = "zzMARKERzz"
	long := marker + strings.Repeat("q", 1000)

	// Positive control: a Process that holds the marker is accepted and kept,
	// and the check below finds the marker in a message that does copy it.
	rows, _, err := parseConns([]byte(rep(goodConn, `"exampled"`, `"`+marker+`"`) + "\n"))
	if err != nil || len(rows) != 1 || !strings.Contains(rows[0].Process, marker) {
		t.Fatalf("control: marker not kept: %+v %v", rows, err)
	}
	if !strings.Contains(errors.New("copies "+marker).Error(), marker) {
		t.Fatal("control: the marker check cannot fail")
	}

	cases := map[string]map[string]string{
		"connections": {
			"proto":        rep(goodConn, `"tcp"`, `"`+long+`"`),
			"local ip":     rep(goodConn, `"10.0.0.5"`, `"`+long+`"`),
			"member name":  rep(goodConn, `"Pid":812`, `"Pid":812,"`+long+`":1`),
			"long process": rep(goodConn, `"exampled"`, `"`+strings.Repeat("p", 1025)+marker+`"`),
			"syntax":       `{"Proto":"` + long,
			"null unknown": rep(goodConn, `"Pid":812`, `"Pid":812,"`+long+`":null`),
		},
		"logons": {
			"time":        rep(goodLogon, `2026-12-10T22:14:05Z`, long),
			"source ip":   rep(goodLogon, `"192.0.2.7"`, `"`+long+`"`),
			"member name": rep(goodLogon, `"EventID":4624`, `"EventID":4624,"`+long+`":1`),
			"syntax":      `{"Account":"` + long,
		},
		"software": {
			"source":      rep(goodSoftware, `"debian"`, `"`+long+`"`),
			"member name": rep(goodSoftware, `"Name"`, `"`+long+`"`),
			"syntax":      `{"Source":"` + long,
		},
	}
	for parser, byName := range cases {
		for name, line := range byName {
			t.Run(parser+"/"+name, func(t *testing.T) {
				_, rej, err := rowParsers[parser].parse([]byte(line + "\n"))
				if err != nil || len(rej) != 1 {
					t.Fatalf("rej=%+v err=%v", rej, err)
				}
				if msg := rej[0].Err.Error(); strings.Contains(msg, marker) {
					t.Errorf("rejection error copies input: %.120s", msg)
				}
			})
		}
	}
}

func TestRows_NeedHostKey(t *testing.T) {
	noop := func(Connection) error { return nil }
	if _, err := ParseConnections(strings.NewReader(""), testInput, "", noop); err == nil {
		t.Error("ParseConnections accepted an empty host key")
	}
	if _, err := ParseLogons(strings.NewReader(""), testInput, "", func(Logon) error { return nil }); err == nil {
		t.Error("ParseLogons accepted an empty host key")
	}
	if _, err := ParseSoftware(strings.NewReader(""), testInput, "", func(Software) error { return nil }); err == nil {
		t.Error("ParseSoftware accepted an empty host key")
	}
}

func TestRows_TooManyRejectionsAborts(t *testing.T) {
	for name, p := range rowParsers {
		t.Run(name, func(t *testing.T) {
			data := strings.Repeat("{}\n", MaxRejections+1)
			_, rej, err := p.parse([]byte(data))
			if !errors.Is(err, ErrTooManyRejections) || len(rej) != MaxRejections {
				t.Fatalf("err=%v rejections=%d", err, len(rej))
			}
		})
	}
}

func TestRows_CallbackErrorStopsParse(t *testing.T) {
	stop := errors.New("stop")
	calls := 0
	_, err := ParseSoftware(strings.NewReader(goodSoftware+"\n"+goodSoftware+"\n"), testInput, rowsHost, func(Software) error {
		calls++
		return stop
	})
	if !errors.Is(err, stop) || calls != 1 {
		t.Fatalf("err=%v calls=%d", err, calls)
	}
}

func fuzzRefs(t *testing.T, data []byte, refs []evidence.Ref, rej []Rejection, err error) {
	t.Helper()
	if err != nil && !errors.Is(err, ErrTooManyRejections) {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rej) > MaxRejections {
		t.Fatalf("%d rejections, above the cap", len(rej))
	}
	for _, r := range refs {
		if r.Offset < 0 || r.Length <= 0 || r.Offset+r.Length > int64(len(data)) {
			t.Fatalf("ref out of range: %+v (input %d bytes)", r, len(data))
		}
		if hexSum(data[r.Offset:r.Offset+r.Length]) != r.RecordSHA256 {
			t.Fatalf("ref hash does not match its bytes: %+v", r)
		}
	}
}

func addRowSeeds(f *testing.F, good string) {
	f.Add([]byte(good + "\n" + good))
	f.Add([]byte(good + "\r\n"))
	f.Add([]byte("\n\n{}\n[]\n\xff\n"))
	f.Add([]byte(strings.Repeat("{", 100)))
	f.Add([]byte(EndRow))
}

func FuzzParseConnections(f *testing.F) {
	addRowSeeds(f, goodConn)
	f.Add([]byte(goodListener + "\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		refs, rej, err := connRefs(data)
		fuzzRefs(t, data, refs, rej, err)
	})
}

func FuzzParseLogons(f *testing.F) {
	addRowSeeds(f, goodLogon)
	f.Fuzz(func(t *testing.T, data []byte) {
		refs, rej, err := logonRefs(data)
		fuzzRefs(t, data, refs, rej, err)
	})
}

func FuzzParseSoftware(f *testing.F) {
	addRowSeeds(f, goodSoftware)
	f.Fuzz(func(t *testing.T, data []byte) {
		refs, rej, err := softwareRefs(data)
		fuzzRefs(t, data, refs, rej, err)
	})
}
