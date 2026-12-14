package asset

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
)

const header = "asset_id,client_id,fqdn,zone_class,critical,in_scope,host_id\n"

func load(t *testing.T, csv string) (*Inventory, []Rejection) {
	t.Helper()
	inv, rej, err := Load(strings.NewReader(csv))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return inv, rej
}

func TestZeroAssetFailsClosed(t *testing.T) {
	var a Asset
	if a.Class != ClassOT || a.InScope || a.Known {
		t.Fatalf("zero Asset = %+v, want OT, out of scope, unknown", a)
	}
}

func TestLoad_Fixture(t *testing.T) {
	data, err := os.ReadFile("testdata/inventory_v2.csv")
	if err != nil {
		t.Fatal(err)
	}
	inv, rej, err := Load(bytes.NewReader(data))
	if err != nil || len(rej) != 0 {
		t.Fatalf("rej=%+v err=%v", rej, err)
	}

	cases := []struct {
		client   string
		id       string
		class    Class
		critical bool
		inScope  bool
	}{
		{"C.0a1b2c3d4e5f6071", "WS-ENG-01", ClassOT, false, true},
		{"C.1122334455667788", "HIST-01", ClassOT, true, true},
		{"C.aabbccddeeff0011", "WS-OFF-17", ClassIT, false, true},
		{"C.ffeeddccbbaa9988", "DC-01", ClassIT, true, true},
		{"C.0000000000000abc", "LAPTOP-VENDOR-3", ClassIT, false, false},
	}
	for _, c := range cases {
		a := inv.Lookup(c.client)
		if !a.Known || a.ID != c.id || a.Class != c.class || a.Critical != c.critical || a.InScope != c.inScope {
			t.Errorf("Lookup(%s) = %+v", c.client, a)
		}
	}
}

func TestLookup_UnknownClientIsOTAndOutOfScope(t *testing.T) {
	inv, _ := load(t, header+"A1,C.aabbccddeeff0011,a.example,IT,no,yes,\n")
	a := inv.Lookup("C.9999999999999999")
	if a.Known || a.Class != ClassOT || a.InScope {
		t.Fatalf("unknown client = %+v, want unknown OT out of scope", a)
	}
	if a.ClientID != "C.9999999999999999" {
		t.Errorf("ClientID = %q, want the looked-up ID", a.ClientID)
	}
}

// Only the exact token IT gives IT. Each near miss is a rejected row, so its
// asset stays unknown: OT and out of scope.
func TestLoad_OnlyExactITTagGivesIT(t *testing.T) {
	good := "A1,C.aabbccddeeff0011,a.example,IT,no,yes,"
	for name, row := range map[string]string{
		"lower case":     strings.Replace(good, ",IT,", ",it,", 1),
		"leading space":  strings.Replace(good, ",IT,", ", IT,", 1),
		"trailing space": strings.Replace(good, ",IT,", ",IT ,", 1),
		"empty":          strings.Replace(good, ",IT,", ",,", 1),
		"other word":     strings.Replace(good, ",IT,", ",corporate,", 1),
		"IT/OT":          strings.Replace(good, ",IT,", ",IT/OT,", 1),
	} {
		t.Run(name, func(t *testing.T) {
			inv, rej := load(t, header+row+"\n")
			if len(rej) != 1 || rej[0].Line != 2 {
				t.Fatalf("rejections = %+v, want line 2", rej)
			}
			if a := inv.Lookup("C.aabbccddeeff0011"); a.Known || a.Class != ClassOT || a.InScope {
				t.Errorf("asset = %+v, want unknown OT out of scope", a)
			}
		})
	}
	// Positive control: the unchanged row loads as IT.
	inv, rej := load(t, header+good+"\n")
	if a := inv.Lookup("C.aabbccddeeff0011"); len(rej) != 0 || a.Class != ClassIT || !a.Known {
		t.Fatalf("control: asset=%+v rej=%+v", a, rej)
	}
}

func TestLoad_RejectsBadValues(t *testing.T) {
	good := "A1,C.aabbccddeeff0011,a.example,IT,no,yes,"
	for name, row := range map[string]string{
		"critical not yes or no": strings.Replace(good, ",no,yes,", ",maybe,yes,", 1),
		"in scope not yes or no": strings.Replace(good, ",no,yes,", ",no,Y,", 1),
		"bad client id":          strings.Replace(good, "C.aabbccddeeff0011", "C.AABB", 1),
		"empty asset id":         strings.Replace(good, "A1,", ",", 1),
		"asset id odd chars":     strings.Replace(good, "A1,", "A1;rm,", 1),
		"formula asset id":       strings.Replace(good, "A1,", "=cmd|' /C calc'!A0,", 1),
		"fqdn control char":      strings.Replace(good, "a.example", "a.\x01example", 1),
	} {
		t.Run(name, func(t *testing.T) {
			inv, rej := load(t, header+row+"\n")
			if len(rej) != 1 || rej[0].Line != 2 {
				t.Fatalf("rejections = %+v, want line 2", rej)
			}
			if inv.Lookup("C.aabbccddeeff0011").Known {
				t.Error("a rejected row still produced a known asset")
			}
		})
	}
}

// Two rows that claim one client, or one asset ID, cannot both be right, and
// Fiach cannot tell which one is. All of them are rejected.
func TestLoad_DuplicatesMakeEveryClaimantUnknown(t *testing.T) {
	for name, rows := range map[string]string{
		"same client id": "A1,C.aabbccddeeff0011,a.example,IT,no,yes,\n" +
			"A2,C.aabbccddeeff0011,b.example,OT,no,yes,\n",
		"same asset id": "A1,C.aabbccddeeff0011,a.example,IT,no,yes,\n" +
			"A1,C.1111111111111111,b.example,IT,no,yes,\n",
		// The second claimant is rejected for another column. It still
		// claims the client, so the IT row must not win by default.
		"same client id, other row rejected": "A1,C.aabbccddeeff0011,a.example,IT,no,yes,\n" +
			"A2,C.aabbccddeeff0011,b.example,OT,maybe,yes,\n",
		"same asset id, other row rejected": "A1,C.aabbccddeeff0011,a.example,IT,no,yes,\n" +
			"A1,C.BAD,b.example,OT,no,yes,\n",
	} {
		t.Run(name, func(t *testing.T) {
			inv, rej := load(t, header+rows)
			if len(rej) != 2 {
				t.Fatalf("rejections = %+v, want both rows", rej)
			}
			for _, c := range []string{"C.aabbccddeeff0011", "C.1111111111111111"} {
				if inv.Lookup(c).Known {
					t.Errorf("%s is known after a duplicate", c)
				}
			}
		})
	}
}

func TestLoad_FailsWholeFile(t *testing.T) {
	good := "A1,C.aabbccddeeff0011,a.example,IT,no,yes,\n"
	for name, csv := range map[string]string{
		"empty file":           "",
		"wrong header":         "id,client,fqdn,zone,critical,scope\n" + good,
		"header column order":  "client_id,asset_id,fqdn,zone_class,critical,in_scope,host_id\n" + good,
		"extra field in row":   header + "A1,C.aabbccddeeff0011,a.example,IT,no,yes,,extra\n",
		"missing field in row": header + "A1,C.aabbccddeeff0011,a.example,IT,no\n",
		"bare quote":           header + "A\"1,C.aabbccddeeff0011,a.example,IT,no,yes,\n",
		"invalid utf-8":        header + "A1,C.aabbccddeeff0011,a.\xffexample,IT,no,yes,\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := Load(strings.NewReader(csv)); err == nil {
				t.Error("Load accepted the file")
			}
		})
	}
	// Positive control: the header plus the good row loads.
	if _, _, err := Load(strings.NewReader(header + good)); err != nil {
		t.Fatalf("control: %v", err)
	}
}

// The byte limit is tested with few rows, so the row limit cannot answer
// first; the row limit is tested with a file under the byte limit.
func TestLoad_SizeLimits(t *testing.T) {
	big := header + strings.Repeat("x", MaxInventoryBytes)
	if _, _, err := Load(strings.NewReader(big)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("bytes: err = %v, want ErrTooLarge", err)
	}

	var b strings.Builder
	b.WriteString(header)
	for i := range MaxRows + 1 {
		fmt.Fprintf(&b, "A%d,C.%016x,a.example,IT,no,yes,\n", i, i)
	}
	if b.Len() > MaxInventoryBytes {
		t.Fatalf("row-limit fixture is %d bytes, above the byte limit", b.Len())
	}
	if _, _, err := Load(strings.NewReader(b.String())); !errors.Is(err, ErrTooLarge) {
		t.Errorf("rows: err = %v, want ErrTooLarge", err)
	}
}

func TestLoad_RejectionErrorsDoNotCopyInput(t *testing.T) {
	good := "A2,C.1111111111111111,b.example,IT,no,yes,\n"
	inv, rej := load(t, header+"A1,C.aabbccddeeff0011,a.example,zzMARKERzz,no,yes,\n"+good)
	if len(rej) != 1 || strings.Contains(rej[0].Err.Error(), "zzMARKERzz") {
		t.Fatalf("rejection = %+v", rej)
	}
	// Positive control: the good row in the same file loads.
	if !inv.Lookup("C.1111111111111111").Known {
		t.Fatal("control: good row not loaded")
	}
	// A CSV syntax error must not copy the file either.
	_, _, err := Load(strings.NewReader(header + "zzMARKERzz\"x,C.1,a,IT,no,yes,\n"))
	if err == nil || strings.Contains(err.Error(), "zzMARKERzz") {
		t.Fatalf("syntax error = %v", err)
	}
}

func TestLookup_NilInventoryFailsClosed(t *testing.T) {
	var inv *Inventory
	a := inv.Lookup("C.aabbccddeeff0011")
	if a.Known || a.Class != ClassOT || a.InScope {
		t.Fatalf("nil inventory gave %+v", a)
	}
}

func TestLoad_FileFormatVariants(t *testing.T) {
	row := "A1,C.aabbccddeeff0011,a.example,IT,no,yes,"
	for name, csv := range map[string]string{
		"byte-order mark": "\ufeff" + header + row + "\n",
		"CRLF":            strings.ReplaceAll(header+row+"\n", "\n", "\r\n"),
		"quoted cells":    header + `"A1","C.aabbccddeeff0011","a.example","IT","no","yes",""` + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			inv, rej := load(t, csv)
			a := inv.Lookup("C.aabbccddeeff0011")
			if len(rej) != 0 || !a.Known || a.Class != ClassIT {
				t.Fatalf("asset=%+v rej=%+v", a, rej)
			}
		})
	}
}

// Every Asset carries the host key it was resolved for, known or not, so
// policy can refuse a Finding paired with another host's asset.
func TestLookup_SetsHostKey(t *testing.T) {
	inv, _ := load(t, header+"A1,C.aabbccddeeff0011,a.example,IT,no,yes,\n")
	for _, id := range []string{"C.aabbccddeeff0011", "C.9999999999999999"} {
		if a := inv.Lookup(id); a.HostKey != ClientHostKey(id) || a.HostKey != "client:"+id {
			t.Errorf("Lookup(%s).HostKey = %q", id, a.HostKey)
		}
	}
	var none *Inventory
	if a := none.Lookup("C.aabbccddeeff0011"); a.HostKey != "client:C.aabbccddeeff0011" {
		t.Errorf("nil inventory HostKey = %q", a.HostKey)
	}
}

const (
	hostIDA = "0f8c2a6e-1b7d-4e3a-9c55-2d4f6a8b0c1e"
	hostIDB = "11111111-2222-4333-8444-555555555555"
	hostIDC = "22222222-3333-4444-8555-666666666666"
	hostIDD = "33333333-4444-4555-8666-777777777777"
	zipKey  = "collection:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

func TestLoad_Version2Columns(t *testing.T) {
	inv, rej := load(t, header+
		"A1,,ws-1.plant.example,IT,no,yes,"+hostIDA+"\n"+ // no Velociraptor client
		"A2,C.aabbccddeeff0011,ws-2.plant.example,OT,no,yes,\n") // not enrolled
	if len(rej) != 0 {
		t.Fatalf("rejections = %+v", rej)
	}
	// An empty client_id is never a lookup key.
	if a := inv.Lookup(""); a.Known {
		t.Fatalf("Lookup(\"\") = %+v", a)
	}
	if a := inv.Lookup("C.aabbccddeeff0011"); !a.Known || a.ID != "A2" || a.HostID != "" {
		t.Fatalf("Lookup = %+v", a)
	}
}

func TestLoad_Version2Rejects(t *testing.T) {
	// Positive control: each case below is one of these rows with one defect,
	// and these rows load clean, so a rejection is for the defect alone.
	control := "A1,,ws-1.plant.example,IT,no,yes," + hostIDA + "\n" + "A2,,ws-2.plant.example,IT,no,yes,\n"
	if _, rej := load(t, header+control); len(rej) != 0 {
		t.Fatalf("control rejections = %+v", rej)
	}
	for name, rows := range map[string]string{
		"host id with odd chars": "A1,,ws-1.plant.example,IT,no,yes,abc;rm\n",
		// The FQDN now decides identity, so it must be an ASCII DNS name: a
		// look-alike letter must not pass for another host's name.
		"fqdn not ASCII":   "A1,,ws-\u212a.plant.example,IT,no,yes,\n",
		"fqdn with space":  "A1,,ws 1.plant.example,IT,no,yes,\n",
		"fqdn empty label": "A1,,ws-1..example,IT,no,yes,\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, rej := load(t, header+rows); len(rej) != 1 {
				t.Fatalf("rejections = %+v, want 1", rej)
			}
		})
	}
	// Two rows with one host_id or one FQDN are ambiguous: both rejected.
	for name, rows := range map[string]string{
		"same host id": "A1,,ws-1.plant.example,IT,no,yes," + hostIDA + "\n" +
			"A2,,ws-2.plant.example,IT,no,yes," + strings.ToUpper(hostIDA) + "\n",
		// A1 is enrolled and matches, so only the FQDN rule can refuse it.
		"same fqdn": "A1,,ws-1.plant.example,IT,no,yes," + hostIDA + "\n" +
			"A2,,WS-1.plant.example.,OT,no,yes," + hostIDB + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			inv, rej := load(t, header+rows)
			if len(rej) != 2 {
				t.Fatalf("rejections = %+v, want both rows", rej)
			}
			if a := inv.VerifyCollection(zipKey, "A1", Observed{Hostname: "ws-1", Fqdn: "ws-1.plant.example", HostID: hostIDA}); a.Known {
				t.Fatalf("a rejected row verified: %+v", a)
			}
		})
	}
}

func verifyInv(t *testing.T) *Inventory {
	t.Helper()
	inv, rej := load(t, header+
		"WS-ENG-01,,ws-eng-01.plant.example,OT,no,yes,"+hostIDA+"\n"+
		"WS-OFF-17,C.aabbccddeeff0011,ws-off-17.corp.example,IT,no,yes,"+hostIDB+"\n"+
		"HMI-02,,hmi-02.plant.example,OT,yes,yes,\n"+
		"KIOSK-1,,kiosk-1.corp.example,IT,no,yes,"+hostIDC+"\n"+
		"DOT-1,,dot-1.corp.example.,IT,no,yes,"+hostIDD+"\n")
	if len(rej) != 0 {
		t.Fatalf("rejections = %+v", rej)
	}
	return inv
}

func TestVerifyCollection_Match(t *testing.T) {
	inv := verifyInv(t)
	// Case and a trailing dot differ; the names are the same host.
	a := inv.VerifyCollection(zipKey, "WS-OFF-17", Observed{Hostname: "WS-OFF-17", Fqdn: "ws-off-17.CORP.example.", HostID: strings.ToUpper(hostIDB)})
	if !a.Known || !a.Verified || a.Unverified || a.ID != "WS-OFF-17" || a.Class != ClassIT || !a.InScope || a.HostKey != zipKey {
		t.Fatalf("asset = %+v", a)
	}
	// Lookup finds an asset by client ID and checks no host identity.
	if l := inv.Lookup("C.aabbccddeeff0011"); !l.Known || l.Verified {
		t.Fatalf("Lookup = %+v, want known and not verified", l)
	}
}

// Any mismatch gives an unverified host: a separate record that copies
// nothing from the claimed asset, so policy refuses every action on it.
func TestVerifyCollection_MismatchIsUnverified(t *testing.T) {
	inv := verifyInv(t)
	ok := Observed{Hostname: "ws-off-17", Fqdn: "ws-off-17.corp.example", HostID: hostIDB}
	cases := []struct {
		name    string
		claimed string
		seen    Observed
		want    string
	}{
		{"hostname differs", "WS-OFF-17", Observed{"ws-off-18", ok.Fqdn, ok.HostID}, MismatchHostname},
		{"fqdn differs", "WS-OFF-17", Observed{ok.Hostname, "ws-off-17.plant.example", ok.HostID}, MismatchFqdn},
		{"host id differs", "WS-OFF-17", Observed{ok.Hostname, ok.Fqdn, hostIDA}, MismatchHostID},
		{"host id empty", "WS-OFF-17", Observed{ok.Hostname, ok.Fqdn, ""}, MismatchHostID},
		{"not enrolled", "HMI-02", Observed{"hmi-02", "hmi-02.plant.example", hostIDA}, MismatchNotEnrolled},
		// Two empty HostIDs are not a match.
		{"not enrolled, none seen", "HMI-02", Observed{"hmi-02", "hmi-02.plant.example", ""}, MismatchNotEnrolled},
		{"unknown asset id", "NOPE", ok, MismatchUnknownAsset},
		{"empty claim", "", ok, MismatchUnknownAsset},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := inv.VerifyCollection(zipKey, c.claimed, c.seen)
			if a.Known || a.Verified || !a.Unverified || a.Class != ClassOT || a.InScope || a.Critical {
				t.Fatalf("asset = %+v, want unverified, unknown, OT, out of scope", a)
			}
			if a.ID != "" || a.ClientID != "" || a.FQDN != "" || a.HostID != "" || a.HostKey != zipKey || a.ClaimedID != c.claimed {
				t.Fatalf("asset = %+v: copied claimed fields or lost the key", a)
			}
			if !slices.Contains(a.Mismatches, c.want) {
				t.Fatalf("mismatches = %q, want %q", a.Mismatches, c.want)
			}
		})
	}
	// Unicode case folding maps the Kelvin sign to k; ASCII folding must not.
	if a := inv.VerifyCollection(zipKey, "WS-ENG-01", Observed{"ws-eng-01", "ws-eng-01.plant.example", hostIDA}); !a.Known {
		t.Fatalf("control: matching collection not verified: %+v", a)
	}
	if a := inv.VerifyCollection(zipKey, "KIOSK-1", Observed{"kiosk-1", "kiosk-1.corp.example", hostIDC}); !a.Known {
		t.Fatalf("control: matching kiosk not verified: %+v", a)
	}
	if a := inv.VerifyCollection(zipKey, "KIOSK-1", Observed{"\u212aiosk-1", "\u212aiosk-1.corp.example", hostIDC}); a.Known {
		t.Fatal("a Kelvin sign passed for k")
	}
}

func TestVerifyCollection_NilInventory(t *testing.T) {
	var inv *Inventory
	a := inv.VerifyCollection(zipKey, "A1", Observed{})
	if a.Known || !a.Unverified || a.HostKey != zipKey {
		t.Fatalf("asset = %+v", a)
	}
}

// The trailing dot is ignored on the inventory side as well as the seen side.
func TestVerifyCollection_InventoryTrailingDot(t *testing.T) {
	inv := verifyInv(t)
	if a := inv.VerifyCollection(zipKey, "DOT-1", Observed{"dot-1", "dot-1.corp.example", hostIDD}); !a.Known {
		t.Fatalf("asset = %+v", a)
	}
}

func TestInventory_ByID(t *testing.T) {
	inv, _ := load(t, header+"WS-OFF-17,C.aabbccddeeff0011,ws-off-17.example.test,IT,no,yes,\n")
	a := inv.ByID("WS-OFF-17")
	if !a.Known || a.ID != "WS-OFF-17" || a.Class != ClassIT || !a.InScope {
		t.Fatalf("ByID(known) = %+v", a)
	}
	a.InScope, a.Class, a.ID = false, ClassOT, "CHANGED"
	if again := inv.ByID("WS-OFF-17"); !again.InScope || again.Class != ClassIT || again.ID != "WS-OFF-17" {
		t.Errorf("ByID returns a shared asset: second call = %+v", again)
	}
	for name, got := range map[string]Asset{
		"missing": inv.ByID("NOPE"),
		"nil":     (*Inventory)(nil).ByID("NOPE"),
	} {
		if got.Known || got.Class != ClassOT || got.InScope || got.ID != "NOPE" {
			t.Errorf("%s: ByID = %+v, want unknown OT out of scope with ID NOPE", name, got)
		}
	}
}

const headerV3 = "asset_id,client_id,fqdn,zone_class,critical,in_scope,host_id,ips,zone,vendor,product,firmware\n"

func TestLoad_Version3Columns(t *testing.T) {
	inv, rej := load(t, headerV3+"PLC-01,,plc-01.plant.example,OT,yes,yes,,10.1.2.3 fd00::5,z-ot-1,Example Controls,exampleplc,4.2.1\n")
	if len(rej) != 0 {
		t.Fatalf("rejections = %+v", rej)
	}
	a := inv.ByID("PLC-01")
	if !a.Known || len(a.IPs) != 2 || a.IPs[0] != netip.MustParseAddr("10.1.2.3") || a.IPs[1] != netip.MustParseAddr("fd00::5") {
		t.Fatalf("IPs = %v, want 10.1.2.3 and fd00::5", a.IPs)
	}
	if a.Zone != "z-ot-1" || a.Vendor != "Example Controls" || a.Product != "exampleplc" || a.Firmware != "4.2.1" {
		t.Fatalf("asset = %+v", a)
	}
}

func TestLoad_Version2StillLoads(t *testing.T) {
	data, err := os.ReadFile("testdata/inventory_v2.csv")
	if err != nil {
		t.Fatal(err)
	}
	inv, rej, err := Load(bytes.NewReader(data))
	if err != nil || len(rej) != 0 {
		t.Fatalf("rej=%+v err=%v", rej, err)
	}
	a := inv.ByID("WS-ENG-01")
	if !a.Known || len(a.IPs) != 0 || a.Zone != "" || a.Vendor != "" || a.Product != "" || a.Firmware != "" {
		t.Fatalf("version 2 asset = %+v, want no version 3 fields", a)
	}
}

func TestLoad_Version3Fixture(t *testing.T) {
	data, err := os.ReadFile("testdata/inventory_v3.csv")
	if err != nil {
		t.Fatal(err)
	}
	inv, rej, err := Load(bytes.NewReader(data))
	if err != nil || len(rej) != 0 {
		t.Fatalf("rej=%+v err=%v", rej, err)
	}
	if n := len(inv.All()); n != 3 {
		t.Fatalf("All() has %d assets, want 3", n)
	}
}

func TestLoad_DuplicateIPRejectsFile(t *testing.T) {
	for name, second := range map[string]string{
		"same address":          "10.1.2.3",
		"IPv4-mapped IPv6 form": "::ffff:10.1.2.3",
	} {
		t.Run(name, func(t *testing.T) {
			inv, rej, err := Load(strings.NewReader(headerV3 +
				"PLC-01,,plc-01.plant.example,OT,yes,yes,,10.1.2.3,z-ot-1,,,\n" +
				"PLC-02,,plc-02.plant.example,OT,no,yes,," + second + ",z-ot-1,,,\n"))
			if err == nil || !strings.Contains(err.Error(), "ips") || !strings.Contains(err.Error(), "lines 2 and 3") {
				t.Fatalf("err = %v, want a duplicate ips error naming lines 2 and 3", err)
			}
			if inv != nil || rej != nil {
				t.Fatalf("inv=%v rej=%+v, want none", inv, rej)
			}
		})
	}
}

func TestLoad_BadIPRejectsRow(t *testing.T) {
	for name, ips := range map[string]string{
		"incomplete address": "10.1.2",
		"empty element":      "10.1.2.3  fd00::5",
		"trailing space":     "10.1.2.3 ",
		"zoned address":      "fe80::1%eth0",
		"repeated address":   "10.1.2.3 10.1.2.3",
	} {
		t.Run(name, func(t *testing.T) {
			inv, rej := load(t, headerV3+"PLC-01,,plc-01.plant.example,OT,yes,yes,,"+ips+",z-ot-1,,,\n")
			if len(rej) != 1 || rej[0].Line != 2 || !strings.Contains(rej[0].Err.Error(), "ips") {
				t.Fatalf("rejections = %+v, want line 2, column ips", rej)
			}
			if inv.ByID("PLC-01").Known {
				t.Error("a rejected row still produced a known asset")
			}
		})
	}
}

// The vendor, product and firmware columns take up to 256 bytes each. The
// zone column holds a zone ID (see TestLoad_ZoneCellIsAZoneID).
func TestLoad_V3TextColumnLimit(t *testing.T) {
	fields := []string{"PLC-01", "", "plc-01.plant.example", "OT", "yes", "yes", "", "10.1.2.3", "z", "v", "p", "f"}
	columnAt := map[string]int{"vendor": 9, "product": 10, "firmware": 11}
	for column, i := range columnAt {
		t.Run(column, func(t *testing.T) {
			atLimit := slices.Clone(fields)
			atLimit[i] = strings.Repeat("x", 256)
			if _, rej := load(t, headerV3+strings.Join(atLimit, ",")+"\n"); len(rej) != 0 {
				t.Fatalf("256 bytes rejected: %+v", rej)
			}
			over := slices.Clone(fields)
			over[i] = strings.Repeat("x", 257)
			inv, rej := load(t, headerV3+strings.Join(over, ",")+"\n")
			if len(rej) != 1 || rej[0].Line != 2 || !strings.Contains(rej[0].Err.Error(), column) {
				t.Fatalf("rejections = %+v, want line 2, column %s", rej, column)
			}
			if inv.ByID("PLC-01").Known {
				t.Error("a rejected row still produced a known asset")
			}
		})
	}
}

// A zone cell is empty or a zone ID of the register's form. Any other text
// cannot name a register zone, so the row is rejected: a typo must not leave
// an asset in no zone without notice.
func TestLoad_ZoneCellIsAZoneID(t *testing.T) {
	row := func(zone string) string {
		return headerV3 + "PLC-01,,plc-01.plant.example,OT,yes,yes,,10.1.2.3," + zone + ",,,\n"
	}
	for name, zone := range map[string]string{
		"space":     `"ot cell"`,
		"slash":     "ot/cell",
		"65 bytes":  strings.Repeat("z", 65),
		"bidi mark": "ot\u202ecell",
		"control":   "ot\x01cell",
		"comma":     `"ot,cell"`,
		"non-ASCII": "zone\u00e9",
		"formula":   "=cmd",
	} {
		t.Run(name, func(t *testing.T) {
			inv, rej := load(t, row(zone))
			if len(rej) != 1 || rej[0].Line != 2 || !strings.Contains(rej[0].Err.Error(), "zone") {
				t.Fatalf("rejections = %+v, want line 2, column zone", rej)
			}
			if strings.Contains(rej[0].Err.Error(), strings.Trim(zone, `"`)) {
				t.Errorf("the error holds the cell: %v", rej[0].Err)
			}
			if inv.ByID("PLC-01").Known {
				t.Error("a rejected row still produced a known asset")
			}
		})
	}
	// Positive control: an empty cell, a zone ID and 64 bytes load.
	for _, zone := range []string{"", "ot-cell", "Zone_1.a-b", strings.Repeat("z", 64)} {
		if inv, rej := load(t, row(zone)); len(rej) != 0 || inv.ByID("PLC-01").Zone != zone {
			t.Errorf("control: zone %q: rej=%+v", zone, rej)
		}
	}
}

func TestLoad_HeaderErrorNamesVersions(t *testing.T) {
	_, _, err := Load(strings.NewReader("id,client,fqdn,zone,critical,scope\nA1,C.aabbccddeeff0011,a.example,IT,no,yes,\n"))
	if err == nil || !strings.Contains(err.Error(), "version 2") || !strings.Contains(err.Error(), "version 3") {
		t.Fatalf("err = %v, want one naming version 2 and version 3", err)
	}
}

func TestLookup_CarriesVersion3Fields(t *testing.T) {
	inv, rej := load(t, headerV3+"PLC-01,C.0123456789abcdef,plc-01.plant.example,OT,yes,yes,,10.1.2.3,z-ot-1,Example Controls,exampleplc,4.2.1\n")
	if len(rej) != 0 {
		t.Fatalf("rejections = %+v", rej)
	}
	a := inv.Lookup("C.0123456789abcdef")
	if !a.Known || len(a.IPs) != 1 || a.Zone != "z-ot-1" || a.Vendor != "Example Controls" || a.Product != "exampleplc" || a.Firmware != "4.2.1" {
		t.Fatalf("Lookup = %+v", a)
	}
}

func TestLookup_UnknownCarriesNoVersion3Fields(t *testing.T) {
	inv, _ := load(t, headerV3+"PLC-01,C.0123456789abcdef,plc-01.plant.example,OT,yes,yes,,10.1.2.3,z-ot-1,Example Controls,exampleplc,4.2.1\n")
	a := inv.Lookup("C.9999999999999999")
	if a.Known || a.IPs != nil || a.Zone != "" || a.Vendor != "" || a.Product != "" || a.Firmware != "" {
		t.Fatalf("unknown Lookup = %+v, want no version 3 fields", a)
	}
}

func TestVerifyCollection_CarriesVersion3Fields(t *testing.T) {
	inv, rej := load(t, headerV3+"PLC-01,,plc-01.plant.example,OT,yes,yes,"+hostIDA+",10.1.2.3 fd00::5,z-ot-1,Example Controls,exampleplc,4.2.1\n")
	if len(rej) != 0 {
		t.Fatalf("rejections = %+v", rej)
	}
	a := inv.VerifyCollection(zipKey, "PLC-01", Observed{Hostname: "plc-01", Fqdn: "plc-01.plant.example", HostID: hostIDA})
	if !a.Verified || len(a.IPs) != 2 || a.Zone != "z-ot-1" || a.Vendor != "Example Controls" || a.Product != "exampleplc" || a.Firmware != "4.2.1" {
		t.Fatalf("verified asset = %+v", a)
	}
}

// An unverified host is a separate record, so it carries no version 3 field
// from the asset its responder claimed.
func TestVerifyCollection_UnverifiedCarriesNoVersion3Fields(t *testing.T) {
	inv, rej := load(t, headerV3+"PLC-01,,plc-01.plant.example,OT,yes,yes,"+hostIDA+",10.1.2.3 fd00::5,z-ot-1,Example Controls,exampleplc,4.2.1\n")
	if len(rej) != 0 {
		t.Fatalf("rejections = %+v", rej)
	}
	for name, seen := range map[string]Observed{
		"hostname differs": {Hostname: "plc-02", Fqdn: "plc-01.plant.example", HostID: hostIDA},
		"host id differs":  {Hostname: "plc-01", Fqdn: "plc-01.plant.example", HostID: hostIDB},
	} {
		t.Run(name, func(t *testing.T) {
			a := inv.VerifyCollection(zipKey, "PLC-01", seen)
			if a.Known || !a.Unverified || a.IPs != nil || a.Zone != "" || a.Vendor != "" || a.Product != "" || a.Firmware != "" {
				t.Fatalf("unverified asset = %+v, want no version 3 fields", a)
			}
		})
	}
	a := inv.VerifyCollection(zipKey, "NOPE", Observed{})
	if a.IPs != nil || a.Zone != "" || a.Vendor != "" || a.Product != "" || a.Firmware != "" {
		t.Fatalf("unknown asset = %+v, want no version 3 fields", a)
	}
}

func TestInventory_ByIP(t *testing.T) {
	inv, rej := load(t, headerV3+
		"PLC-01,,plc-01.plant.example,OT,yes,yes,,10.1.2.3 fd00::5,z-ot-1,,,\n"+
		"WS-02,,ws-02.corp.example,IT,no,yes,,10.9.9.9,z-it-1,,,\n")
	if len(rej) != 0 {
		t.Fatalf("rejections = %+v", rej)
	}
	a, ok := inv.ByIP(netip.MustParseAddr("fd00::5"))
	if !ok || a.ID != "PLC-01" || a.Zone != "z-ot-1" {
		t.Fatalf("ByIP(fd00::5) = %+v, %v", a, ok)
	}
	// The IPv4-mapped form names the same host as the IPv4 address.
	if a, ok := inv.ByIP(netip.MustParseAddr("::ffff:10.9.9.9")); !ok || a.ID != "WS-02" || a.Class != ClassIT {
		t.Fatalf("ByIP(mapped) = %+v, %v", a, ok)
	}
	if _, ok := inv.ByIP(netip.MustParseAddr("10.1.2.4")); ok {
		t.Error("ByIP found an address no row gives")
	}
	if _, ok := (*Inventory)(nil).ByIP(netip.MustParseAddr("10.1.2.3")); ok {
		t.Error("nil Inventory found an address")
	}
	// ByIP returns a copy: changing the returned addresses leaves the inventory alone.
	a.IPs[0] = netip.Addr{}
	if again, _ := inv.ByIP(netip.MustParseAddr("fd00::5")); again.IPs[0] != netip.MustParseAddr("10.1.2.3") {
		t.Errorf("ByIP shares its address slice: second call = %v", again.IPs)
	}
}

func TestInventory_AllSortedByID(t *testing.T) {
	inv, rej := load(t, headerV3+
		"WS-02,,ws-02.corp.example,IT,no,yes,,10.9.9.9,z-it-1,,,\n"+
		"PLC-01,,plc-01.plant.example,OT,yes,yes,,10.1.2.3,z-ot-1,,,\n")
	if len(rej) != 0 {
		t.Fatalf("rejections = %+v", rej)
	}
	all := inv.All()
	if len(all) != 2 || all[0].ID != "PLC-01" || all[1].ID != "WS-02" {
		t.Fatalf("All() = %+v, want PLC-01 then WS-02", all)
	}
	if n := len((*Inventory)(nil).All()); n != 0 {
		t.Errorf("nil Inventory All() has %d assets", n)
	}
}

func TestLoad_RecordsRowSpan(t *testing.T) {
	row1 := "PLC-01,,plc-01.plant.example,OT,yes,yes,,10.1.2.3,z-ot-1,Example Controls,exampleplc,2.1.0"
	// A quoted cell may hold a line break. The row ends at the record's end.
	row2 := "PLC-02,,plc-02.plant.example,OT,no,yes,,10.1.2.4,z-ot-2,\"Example\nControls\",exampleplc,2.2.0"
	row3 := "PLC-03,,plc-03.plant.example,OT,no,yes,,10.1.2.5,z-ot-3,,,"
	// A byte-order mark, a blank line and mixed line endings must not move the span.
	file := "\ufeff" + headerV3 + "\n" + row1 + "\n\n\r\n" + row2 + "\r\n" + row3
	inv, rej := load(t, file)
	if len(rej) != 0 {
		t.Fatalf("rejections = %+v", rej)
	}
	want := map[string]string{"PLC-01": row1, "PLC-02": row2, "PLC-03": row3}
	for id, text := range want {
		a := inv.ByID(id)
		if a.RowLength == 0 {
			t.Fatalf("%s has no row span", id)
		}
		got := file[a.RowOffset : a.RowOffset+a.RowLength]
		if got != text {
			t.Errorf("%s span reads %q, want %q", id, got, text)
		}
		if sum := sha256.Sum256([]byte(got)); a.RowSHA256 != hex.EncodeToString(sum[:]) {
			t.Errorf("%s RowSHA256 = %q", id, a.RowSHA256)
		}
	}
	if got := inv.ByID("PLC-02").RowLine; got != 6 {
		t.Errorf("PLC-02 RowLine = %d, want 6 (the line that the row starts on)", got)
	}
	// Positive control: the span of the first row is not the span of the last.
	if inv.ByID("PLC-01").RowOffset == inv.ByID("PLC-03").RowOffset {
		t.Error("control: two rows share one span")
	}
}

// A row that ends in a carriage return before its line terminator keeps that
// carriage return in its last cell (the CSV reader removes only the final
// "\r\n"), so the span must keep it too.
func TestLoad_RowSpanKeepsCarriageReturnOfLastCell(t *testing.T) {
	row := "PLC-01,,plc-01.plant.example,OT,yes,yes,,10.1.2.3,z-ot-1,Example Controls,exampleplc,2.1.0\r"
	file := headerV3 + "\n" + row + "\r\n"
	inv, rej := load(t, file)
	if len(rej) != 0 {
		t.Fatalf("rejections = %+v", rej)
	}
	a := inv.ByID("PLC-01")
	if a.Firmware != "2.1.0\r" {
		t.Fatalf("control: Firmware = %q, want the cell to keep its carriage return", a.Firmware)
	}
	if got := file[a.RowOffset : a.RowOffset+a.RowLength]; got != row {
		t.Errorf("span reads %q, want %q", got, row)
	}
	// Positive control: a plain CRLF row loses only its terminator.
	plain := "PLC-02,,plc-02.plant.example,OT,no,yes,,10.1.2.4,z-ot-1,,,"
	file = headerV3 + "\n" + plain + "\r\n"
	inv, _ = load(t, file)
	if a := inv.ByID("PLC-02"); file[a.RowOffset:a.RowOffset+a.RowLength] != plain {
		t.Errorf("control: plain CRLF span = %q", file[a.RowOffset:a.RowOffset+a.RowLength])
	}
}

func FuzzLoad(f *testing.F) {
	v2, err := os.ReadFile("testdata/inventory_v2.csv")
	if err != nil {
		f.Fatal(err)
	}
	v3, err := os.ReadFile("testdata/inventory_v3.csv")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(v2)
	f.Add(v3)
	f.Add([]byte(headerV3 + "PLC-01,,plc-01.plant.example,OT,yes,yes,,10.1.2.3 10.1.2.3,z,,,\n"))
	f.Add([]byte(headerV3 + "PLC-01,,plc-01.plant.example,OT,yes,yes,," + ipsCell(maxIPsPerRow+1) + ",z,,,\n"))
	f.Add([]byte(headerV3 +
		"PLC-01,,plc-01.plant.example,OT,yes,yes,,10.1.2.3,z,,,\n" +
		"PLC-02,,plc-02.plant.example,OT,no,yes,,10.1.2.3,z,,,\n"))
	f.Add([]byte(headerV3 + "PLC-01,,plc-01.plant.example,OT,yes,yes,,10.1.2.3,z,,,2.1.0\r\r\n"))
	f.Add([]byte(headerV3 + "PLC-01,,plc-01.plant.example,OT,yes,yes,,10.1.2.3,z,,,2.1.0\r\r"))
	f.Add([]byte(headerV3 + "PLC-01,,plc-01.plant.example,OT,yes,yes,,10.1.2.3,z,,,2.1.0\r"))
	// A zone cell that is no zone ID, and one at the 64-byte limit.
	f.Add([]byte(headerV3 + "PLC-01,,plc-01.plant.example,OT,yes,yes,,10.1.2.3,\"ot cell\",,,\n"))
	f.Add([]byte(headerV3 + "PLC-01,,plc-01.plant.example,OT,yes,yes,,10.1.2.3," + strings.Repeat("z", 64) + ",,,\n"))
	// Empty lines before and after a row: the span must hold the row only.
	f.Add([]byte(headerV3 + "\n\r\nPLC-01,,plc-01.plant.example,OT,yes,yes,,10.1.2.3,z,,,2.1.0\r\n\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		inv, _, err := Load(bytes.NewReader(data))
		if err != nil {
			return
		}
		rows := rowsByLine(t, data)
		// A file that loads gives each address to at most one asset.
		owner := map[netip.Addr]string{}
		for _, a := range inv.All() {
			for _, ip := range a.IPs {
				if prev, dup := owner[ip]; dup {
					t.Fatalf("%v is on assets %q and %q", ip, prev, a.ID)
				}
				owner[ip] = a.ID
				if got, ok := inv.ByIP(ip); !ok || got.ID != a.ID {
					t.Fatalf("ByIP(%v) = %q, %v, want %q", ip, got.ID, ok, a.ID)
				}
			}
			// The row span lies inside the input and holds the asset ID. (A quoted
			// cell starts with a quote, so the ID is not always the first byte.)
			end := a.RowOffset + a.RowLength
			if a.RowOffset < 0 || a.RowLength <= 0 || end > int64(len(data)) {
				t.Fatalf("asset %q has span %d+%d in %d bytes", a.ID, a.RowOffset, a.RowLength, len(data))
			}
			if !bytes.Contains(data[a.RowOffset:end], []byte(a.ID)) {
				t.Fatalf("the span of asset %q does not hold its ID", a.ID)
			}
			// The span, parsed alone with the same reader settings, gives the
			// cells of the row. The span holds no line terminator, so the
			// check adds one: without it the reader would drop a "\r" that
			// ends the last cell.
			alone := csv.NewReader(bytes.NewReader(append(slices.Clone(data[a.RowOffset:end]), '\r', '\n')))
			alone.FieldsPerRecord = -1
			cells, err := alone.Read()
			if err != nil {
				t.Fatalf("the span of asset %q does not parse alone: %v", a.ID, err)
			}
			if !slices.Equal(cells, rows[a.RowLine]) {
				t.Fatalf("the span of asset %q parses to other cells than the row (line %d)", a.ID, a.RowLine)
			}
			// The span is the row and nothing else: no second record follows
			// (the reader skips empty lines, so a leading one needs its own
			// check), and the span does not start with a line terminator.
			if _, err := alone.Read(); !errors.Is(err, io.EOF) {
				t.Fatalf("the span of asset %q holds more than one record (second read: %v)", a.ID, err)
			}
			if span := data[a.RowOffset:end]; bytes.HasPrefix(span, []byte("\n")) || bytes.HasPrefix(span, []byte("\r\n")) {
				t.Fatalf("the span of asset %q starts with a line terminator", a.ID)
			}
		}
	})
}

// rowsByLine reads the whole file the way Load does and returns each record
// by the line that it starts on.
func rowsByLine(t *testing.T, data []byte) map[int][]string {
	t.Helper()
	cr := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(data, []byte("\ufeff"))))
	head, err := cr.Read()
	if err != nil {
		t.Fatalf("the file loaded but its header does not read again: %v", err)
	}
	cr.FieldsPerRecord = len(head)
	rows := map[int][]string{}
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			return rows
		}
		if err != nil {
			t.Fatalf("the file loaded but a row does not read again: %v", err)
		}
		line, _ := cr.FieldPos(0)
		rows[line] = rec
	}
}

// ipsCell returns n distinct addresses joined by single spaces.
func ipsCell(n int) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = fmt.Sprintf("10.0.%d.%d", i/250, i%250+1)
	}
	return strings.Join(parts, " ")
}

// A cell holds at most maxIPsPerRow addresses, so one row cannot make the
// repeat check run for a very long time.
func TestLoad_IPsPerRowLimit(t *testing.T) {
	row := func(cell string) string {
		return headerV3 + "PLC-01,,plc-01.plant.example,OT,yes,yes,," + cell + ",z-ot-1,,,\n"
	}
	inv, rej := load(t, row(ipsCell(maxIPsPerRow)))
	if len(rej) != 0 || len(inv.ByID("PLC-01").IPs) != maxIPsPerRow {
		t.Fatalf("%d addresses: rejections = %+v, want accepted", maxIPsPerRow, rej)
	}
	inv, rej = load(t, row(ipsCell(maxIPsPerRow+1)))
	if len(rej) != 1 || rej[0].Line != 2 || !strings.Contains(rej[0].Err.Error(), "ips") {
		t.Fatalf("%d addresses: rejections = %+v, want line 2, column ips", maxIPsPerRow+1, rej)
	}
	if inv.ByID("PLC-01").Known {
		t.Error("a rejected row still produced a known asset")
	}
}

func TestInventory_Version(t *testing.T) {
	v2, _ := load(t, header+"A1,,ws-1.plant.example,IT,no,yes,\n")
	v3, _ := load(t, headerV3+"PLC-01,,plc-01.plant.example,OT,yes,yes,,10.1.2.3,z,,,\n")
	if v2.Version() != 2 || v3.Version() != 3 {
		t.Errorf("Version = %d and %d, want 2 and 3", v2.Version(), v3.Version())
	}
	if n := (*Inventory)(nil).Version(); n != 0 {
		t.Errorf("nil Inventory Version = %d, want 0", n)
	}
}

// The hash covers every byte Load read, byte-order mark included, so it
// equals the SHA-256 of the file on disk.
func TestLoad_SHA256(t *testing.T) {
	data, err := os.ReadFile("testdata/inventory_v2.csv")
	if err != nil {
		t.Fatal(err)
	}
	sum := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	inv, _, err := Load(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if got := inv.SHA256(); got != sum(data) {
		t.Errorf("SHA256 = %s, want %s", got, sum(data))
	}
	withBOM := append([]byte("\ufeff"), data...)
	invBOM, _, err := Load(bytes.NewReader(withBOM))
	if err != nil {
		t.Fatal(err)
	}
	if got := invBOM.SHA256(); got != sum(withBOM) {
		t.Errorf("BOM SHA256 = %s, want %s", got, sum(withBOM))
	}
	// Control: the hash can differ, for a one-byte change and for the mark.
	other := append([]byte(nil), data...)
	other[len(other)-1] ^= 0x01
	o, _, err := Load(bytes.NewReader(other))
	if err != nil {
		t.Fatalf("one-byte change: Load: %v", err)
	}
	if o.SHA256() == inv.SHA256() {
		t.Error("a changed file gives the same hash")
	}
	if invBOM.SHA256() == inv.SHA256() {
		t.Error("the byte-order mark does not change the hash")
	}
	var nilInv *Inventory
	if nilInv.SHA256() != "" {
		t.Error("nil Inventory gives a hash")
	}
}
