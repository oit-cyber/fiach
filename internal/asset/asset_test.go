package asset

import (
	"bytes"
	"errors"
	"fmt"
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
