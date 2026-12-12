package asset

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

const header = "asset_id,client_id,fqdn,zone_class,critical,in_scope\n"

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
	data, err := os.ReadFile("testdata/inventory_v1.csv")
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
	inv, _ := load(t, header+"A1,C.aabbccddeeff0011,a.example,IT,no,yes\n")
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
	good := "A1,C.aabbccddeeff0011,a.example,IT,no,yes"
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
	good := "A1,C.aabbccddeeff0011,a.example,IT,no,yes"
	for name, row := range map[string]string{
		"critical not yes or no": strings.Replace(good, ",no,yes", ",maybe,yes", 1),
		"in scope not yes or no": strings.Replace(good, ",no,yes", ",no,Y", 1),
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
		"same client id": "A1,C.aabbccddeeff0011,a.example,IT,no,yes\n" +
			"A2,C.aabbccddeeff0011,b.example,OT,no,yes\n",
		"same asset id": "A1,C.aabbccddeeff0011,a.example,IT,no,yes\n" +
			"A1,C.1111111111111111,b.example,IT,no,yes\n",
		// The second claimant is rejected for another column. It still
		// claims the client, so the IT row must not win by default.
		"same client id, other row rejected": "A1,C.aabbccddeeff0011,a.example,IT,no,yes\n" +
			"A2,C.aabbccddeeff0011,b.example,OT,maybe,yes\n",
		"same asset id, other row rejected": "A1,C.aabbccddeeff0011,a.example,IT,no,yes\n" +
			"A1,C.BAD,b.example,OT,no,yes\n",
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
	good := "A1,C.aabbccddeeff0011,a.example,IT,no,yes\n"
	for name, csv := range map[string]string{
		"empty file":           "",
		"wrong header":         "id,client,fqdn,zone,critical,scope\n" + good,
		"header column order":  "client_id,asset_id,fqdn,zone_class,critical,in_scope\n" + good,
		"extra field in row":   header + "A1,C.aabbccddeeff0011,a.example,IT,no,yes,extra\n",
		"missing field in row": header + "A1,C.aabbccddeeff0011,a.example,IT,no\n",
		"bare quote":           header + "A\"1,C.aabbccddeeff0011,a.example,IT,no,yes\n",
		"invalid utf-8":        header + "A1,C.aabbccddeeff0011,a.\xffexample,IT,no,yes\n",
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
		fmt.Fprintf(&b, "A%d,C.%016x,a.example,IT,no,yes\n", i, i)
	}
	if b.Len() > MaxInventoryBytes {
		t.Fatalf("row-limit fixture is %d bytes, above the byte limit", b.Len())
	}
	if _, _, err := Load(strings.NewReader(b.String())); !errors.Is(err, ErrTooLarge) {
		t.Errorf("rows: err = %v, want ErrTooLarge", err)
	}
}

func TestLoad_RejectionErrorsDoNotCopyInput(t *testing.T) {
	good := "A2,C.1111111111111111,b.example,IT,no,yes\n"
	inv, rej := load(t, header+"A1,C.aabbccddeeff0011,a.example,zzMARKERzz,no,yes\n"+good)
	if len(rej) != 1 || strings.Contains(rej[0].Err.Error(), "zzMARKERzz") {
		t.Fatalf("rejection = %+v", rej)
	}
	// Positive control: the good row in the same file loads.
	if !inv.Lookup("C.1111111111111111").Known {
		t.Fatal("control: good row not loaded")
	}
	// A CSV syntax error must not copy the file either.
	_, _, err := Load(strings.NewReader(header + "zzMARKERzz\"x,C.1,a,IT,no,yes\n"))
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
	row := "A1,C.aabbccddeeff0011,a.example,IT,no,yes"
	for name, csv := range map[string]string{
		"byte-order mark": "\ufeff" + header + row + "\n",
		"CRLF":            strings.ReplaceAll(header+row+"\n", "\n", "\r\n"),
		"quoted cells":    header + `"A1","C.aabbccddeeff0011","a.example","IT","no","yes"` + "\n",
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
	inv, _ := load(t, header+"A1,C.aabbccddeeff0011,a.example,IT,no,yes\n")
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
