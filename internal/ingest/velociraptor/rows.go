package velociraptor

import (
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"strings"
	"time"

	"github.com/oit-cyber/fiach/internal/evidence"
)

// Row parsers for the artifacts Custom.Fiach.Connections, Custom.Fiach.Logons
// and Custom.Fiach.Software (format version 1). Each row is hostile input and
// follows the rules of parse.go: a row that breaks any rule is rejected
// whole, never repaired, and the parse goes on with the next line. The row
// text is the offline results file without its end row (Artifact.Rows).

const (
	// maxRowStringLen bounds every name, path and version string in these rows.
	// A longer value is rejected, never cut.
	maxRowStringLen = 1024
	// maxStateLen bounds a socket state such as "ESTABLISHED".
	maxStateLen = 32
	// maxEventField bounds LogonType and EventID. Both are small codes.
	maxEventField = math.MaxUint16
	maxPort       = math.MaxUint16
)

// Software sources that Custom.Fiach.Software writes.
const (
	SourceWindowsPrograms = "windows.programs"
	SourceDebian          = "debian"
	SourceRHEL            = "rhel"
)

// Connection is one TCP or UDP connection or listener. A listener, or an
// unbound UDP socket, has an unspecified Remote address and Remote port 0.
// Pid 0 and Process "" mean the owner was unknown or unreadable.
type Connection struct {
	HostKey, Proto string
	Local, Remote  netip.AddrPort
	State          string
	Pid            int
	Process        string
	Ref            evidence.Ref
}

// Logon is one logon event. Source is the zero address when the event holds
// none. SID, Domain, LogonType and EventID are empty or 0 when the source
// does not give them.
type Logon struct {
	HostKey, Account, Domain, SID string
	LogonType, EventID            int
	Source                        netip.Addr
	Time                          time.Time // UTC
	Ref                           evidence.Ref
}

// Software is one installed program or package. Publisher and Version may be
// empty. Version is free text: nothing here assumes that it is a number.
type Software struct {
	HostKey, Source, Publisher, Name, Version string
	Ref                                       evidence.Ref
}

// connRow, logonRow and softwareRow are the version 1 column contracts.
// Pointers tell a missing column from a zero value.
type connRow struct {
	Proto      *string `json:"Proto"`
	LocalIP    *string `json:"LocalIP"`
	LocalPort  *int64  `json:"LocalPort"`
	RemoteIP   *string `json:"RemoteIP"`
	RemotePort *int64  `json:"RemotePort"`
	State      *string `json:"State"`
	Pid        *int64  `json:"Pid"`
	Process    *string `json:"Process"`
}

type logonRow struct {
	Account   *string `json:"Account"`
	Domain    *string `json:"Domain"`
	SID       *string `json:"SID"`
	LogonType *int64  `json:"LogonType"`
	SourceIP  *string `json:"SourceIP"`
	Time      *string `json:"Time"`
	EventID   *int64  `json:"EventID"`
}

type softwareRow struct {
	Source    *string `json:"Source"`
	Publisher *string `json:"Publisher"`
	Name      *string `json:"Name"`
	Version   *string `json:"Version"`
}

var (
	connColumns = map[string]bool{
		"Proto": true, "LocalIP": true, "LocalPort": true, "RemoteIP": true,
		"RemotePort": true, "State": true, "Pid": true, "Process": true,
	}
	logonColumns = map[string]bool{
		"Account": true, "Domain": true, "SID": true, "LogonType": true,
		"SourceIP": true, "Time": true, "EventID": true,
	}
	softwareColumns = map[string]bool{
		"Source": true, "Publisher": true, "Name": true, "Version": true,
	}
)

// ParseConnections reads JSONL connection rows from r, the stored input that
// in describes, and calls emit for each accepted row in input order. Each row
// takes hostKey, because the collector ran with no server. It returns the
// rejected lines and stops as Parse does.
func ParseConnections(r io.Reader, in evidence.Input, hostKey string, emit func(Connection) error) ([]Rejection, error) {
	return parseHostRows(r, in, hostKey, emit, parseConnection,
		func(c Connection, ref evidence.Ref) Connection { c.Ref = ref; return c })
}

// ParseLogons is ParseConnections for Custom.Fiach.Logons rows.
func ParseLogons(r io.Reader, in evidence.Input, hostKey string, emit func(Logon) error) ([]Rejection, error) {
	return parseHostRows(r, in, hostKey, emit, parseLogon,
		func(l Logon, ref evidence.Ref) Logon { l.Ref = ref; return l })
}

// ParseSoftware is ParseConnections for Custom.Fiach.Software rows.
func ParseSoftware(r io.Reader, in evidence.Input, hostKey string, emit func(Software) error) ([]Rejection, error) {
	return parseHostRows(r, in, hostKey, emit, parseSoftwareRow,
		func(s Software, ref evidence.Ref) Software { s.Ref = ref; return s })
}

// parseHostRows runs scanRows for a row type that carries only the caller's
// host key: the key goes into each row and into the SourceIDs of its ref.
func parseHostRows[T any](
	r io.Reader,
	in evidence.Input,
	hostKey string,
	emit func(T) error,
	decode func(line []byte, hostKey string) (T, error),
	setRef func(T, evidence.Ref) T,
) ([]Rejection, error) {
	if hostKey == "" {
		return nil, errors.New("velociraptor: offline parse needs a host key")
	}
	return scanRows(r, in,
		func(line []byte) (T, error) { return decode(line, hostKey) },
		func(row T, ref evidence.Ref) T {
			ref.SourceIDs = []string{hostKey}
			return setRef(row, ref)
		},
		emit)
}

func parseConnection(line []byte, hostKey string) (Connection, error) {
	var rw connRow
	if err := decodeStrict(line, &rw, connColumns); err != nil {
		return Connection{}, err
	}
	c := Connection{HostKey: hostKey}
	var err error
	if c.Proto, err = required(rw.Proto, "Proto", func(s string) bool { return s == "tcp" || s == "udp" }); err != nil {
		return Connection{}, err
	}
	localIP, err := requiredIP(rw.LocalIP, "LocalIP")
	if err != nil {
		return Connection{}, err
	}
	localPort, err := requiredPort(rw.LocalPort, "LocalPort", 1)
	if err != nil {
		return Connection{}, err
	}
	remoteIP, err := requiredIP(rw.RemoteIP, "RemoteIP")
	if err != nil {
		return Connection{}, err
	}
	// Port 0 is the remote end of a listener or an unbound UDP socket, which
	// have an unspecified address. A real peer has a port.
	minRemote := uint16(1)
	if remoteIP.IsUnspecified() {
		minRemote = 0
	}
	remotePort, err := requiredPort(rw.RemotePort, "RemotePort", minRemote)
	if err != nil {
		return Connection{}, err
	}
	if c.State, err = requiredString(rw.State, "State", maxStateLen, true); err != nil {
		return Connection{}, err
	}
	pid, err := requiredInt(rw.Pid, "Pid", 0, maxPID)
	if err != nil {
		return Connection{}, err
	}
	if c.Process, err = requiredString(rw.Process, "Process", maxRowStringLen, true); err != nil {
		return Connection{}, err
	}
	c.Local = netip.AddrPortFrom(localIP, localPort)
	c.Remote = netip.AddrPortFrom(remoteIP, remotePort)
	c.Pid = int(pid)
	return c, nil
}

func parseLogon(line []byte, hostKey string) (Logon, error) {
	var rw logonRow
	if err := decodeStrict(line, &rw, logonColumns); err != nil {
		return Logon{}, err
	}
	l := Logon{HostKey: hostKey}
	var err error
	if l.Account, err = requiredString(rw.Account, "Account", maxRowStringLen, false); err != nil {
		return Logon{}, err
	}
	if l.Domain, err = requiredString(rw.Domain, "Domain", maxRowStringLen, true); err != nil {
		return Logon{}, err
	}
	if l.SID, err = requiredString(rw.SID, "SID", maxRowStringLen, true); err != nil {
		return Logon{}, err
	}
	logonType, err := requiredInt(rw.LogonType, "LogonType", 0, maxEventField)
	if err != nil {
		return Logon{}, err
	}
	eventID, err := requiredInt(rw.EventID, "EventID", 0, maxEventField)
	if err != nil {
		return Logon{}, err
	}
	l.LogonType, l.EventID = int(logonType), int(eventID)

	// An empty SourceIP means the event has no address: the zero Addr.
	if rw.SourceIP == nil {
		return Logon{}, fmt.Errorf("%w: SourceIP missing", ErrInvalidRow)
	}
	if *rw.SourceIP != "" {
		if l.Source, err = requiredIP(rw.SourceIP, "SourceIP"); err != nil {
			return Logon{}, err
		}
	}
	if l.Time, err = requiredUTCTime(rw.Time, "Time"); err != nil {
		return Logon{}, err
	}
	return l, nil
}

func parseSoftwareRow(line []byte, hostKey string) (Software, error) {
	var rw softwareRow
	if err := decodeStrict(line, &rw, softwareColumns); err != nil {
		return Software{}, err
	}
	s := Software{HostKey: hostKey}
	var err error
	if s.Source, err = required(rw.Source, "Source", validSource); err != nil {
		return Software{}, err
	}
	if s.Publisher, err = requiredString(rw.Publisher, "Publisher", maxRowStringLen, true); err != nil {
		return Software{}, err
	}
	if s.Name, err = requiredString(rw.Name, "Name", maxRowStringLen, false); err != nil {
		return Software{}, err
	}
	if s.Version, err = requiredString(rw.Version, "Version", maxRowStringLen, true); err != nil {
		return Software{}, err
	}
	return s, nil
}

func validSource(s string) bool {
	return s == SourceWindowsPrograms || s == SourceDebian || s == SourceRHEL
}

// requiredString returns *v when it is present and at most maxLen bytes. An
// empty value is valid only when allowEmpty is set. The text is kept
// byte-exact: see validPath for why.
func requiredString(v *string, name string, maxLen int, allowEmpty bool) (string, error) {
	return required(v, name, func(s string) bool {
		return len(s) <= maxLen && (allowEmpty || s != "")
	})
}

// requiredInt returns *v when it is present and within lo..hi.
func requiredInt(v *int64, name string, lo, hi int64) (int64, error) {
	if v == nil {
		return 0, fmt.Errorf("%w: %s missing", ErrInvalidRow, name)
	}
	if *v < lo || *v > hi {
		return 0, fmt.Errorf("%w: %s outside %d..%d", ErrInvalidRow, name, lo, hi)
	}
	return *v, nil
}

// requiredPort returns *v as a port when it is present and within lo..65535.
func requiredPort(v *int64, name string, lo uint16) (uint16, error) {
	if v == nil {
		return 0, fmt.Errorf("%w: %s missing", ErrInvalidRow, name)
	}
	if *v < int64(lo) || *v > maxPort {
		return 0, fmt.Errorf("%w: %s outside %d..%d", ErrInvalidRow, name, lo, maxPort)
	}
	// The range check above makes this conversion exact.
	return uint16(*v), nil //nolint:gosec // G115: *v is within lo..65535
}

// requiredIP returns the address in *v. An IPv4-mapped IPv6 address becomes
// IPv4, so one host has one key. A zoned address is refused: the zone names
// an interface of the collected host, not an address that a graph can share.
func requiredIP(v *string, name string) (netip.Addr, error) {
	if v == nil {
		return netip.Addr{}, fmt.Errorf("%w: %s missing", ErrInvalidRow, name)
	}
	// The ParseAddr error quotes its input, so it is not wrapped.
	addr, err := netip.ParseAddr(*v)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("%w: %s not an IP address", ErrInvalidRow, name)
	}
	return addr.Unmap(), nil
}

// requiredUTCTime returns the time in *v, which must be RFC 3339 with the Z
// suffix and within the range of minStartTime and maxStartTime.
func requiredUTCTime(v *string, name string) (time.Time, error) {
	if v == nil {
		return time.Time{}, fmt.Errorf("%w: %s missing", ErrInvalidRow, name)
	}
	// The time.Parse error quotes its input, so it is not wrapped.
	t, err := time.Parse(time.RFC3339Nano, *v)
	if err != nil || !strings.HasSuffix(*v, "Z") {
		return time.Time{}, fmt.Errorf("%w: %s not RFC 3339 in UTC", ErrInvalidRow, name)
	}
	if t.Before(minStartTime) || !t.Before(maxStartTime) {
		return time.Time{}, fmt.Errorf("%w: %s outside 1970..2200", ErrInvalidRow, name)
	}
	return t.UTC(), nil
}
