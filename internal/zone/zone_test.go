package zone

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/oit-cyber/fiach/internal/asset"
)

const (
	zonesHeader    = "zone_id,zone_class,cidrs,description\n"
	conduitsHeader = "from_zone,to_zone,protocol,port,description\n"
	// rightToLeftOverride is a hostile zone ID byte sequence: an attacker can
	// use it to make a name display in a different order.
	rightToLeftOverride = "\u202e"
)

// twoZones is a register with a plant zone and an office zone.
const twoZones = zonesHeader +
	"plant-ot,OT,10.1.0.0/16 fd00::/64,Example plant control network\n" +
	"office-it,IT,10.2.0.0/16,Example office network\n"

func mustZones(t *testing.T, csv string) *Register {
	t.Helper()
	reg, err := LoadZones(strings.NewReader(csv))
	if err != nil {
		t.Fatalf("LoadZones: %v", err)
	}
	return reg
}

func mustConduits(t *testing.T, reg *Register, csv string) {
	t.Helper()
	if err := reg.LoadConduits(strings.NewReader(csv)); err != nil {
		t.Fatalf("LoadConduits: %v", err)
	}
}

// prefixCell returns n distinct IPv4 /24 prefixes joined by single spaces.
func prefixCell(n int) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = fmt.Sprintf("10.0.%d.0/24", i)
	}
	return strings.Join(parts, " ")
}

func TestLoadZones_Fixture(t *testing.T) {
	data, err := os.ReadFile("testdata/zones.csv")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := LoadZones(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("LoadZones: %v", err)
	}

	plant, ok := reg.ByID("plant-ot")
	wantPlant := []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16"), netip.MustParsePrefix("fd00::/64")}
	if !ok || plant.Class != asset.ClassOT || !slices.Equal(plant.Prefixes, wantPlant) {
		t.Fatalf("ByID(plant-ot) = %+v, %v", plant, ok)
	}
	office, ok := reg.ByID("office-it")
	if !ok || office.Class != asset.ClassIT || office.Description != "Example office network" {
		t.Fatalf("ByID(office-it) = %+v, %v", office, ok)
	}

	conduits, err := os.ReadFile("testdata/conduits.csv")
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.LoadConduits(bytes.NewReader(conduits)); err != nil {
		t.Fatalf("LoadConduits: %v", err)
	}
	if !reg.Declared("office-it", "plant-ot", "tcp", 443) {
		t.Fatal("fixture conduit not declared")
	}
}

func TestLoadZones_ClassExactText(t *testing.T) {
	for _, class := range []string{"OT", "IT"} {
		mustZones(t, zonesHeader+"a,"+class+",10.0.0.0/8,x\n")
	}
	for _, class := range []string{"ot", "It", "IT ", " IT", "NONE", ""} {
		reg, err := LoadZones(strings.NewReader(zonesHeader + "a," + class + ",10.0.0.0/8,x\n"))
		if err == nil || reg != nil {
			t.Errorf("zone_class %q: reg=%v err=%v, want rejection", class, reg, err)
		}
	}
}

func TestLoadZones_OverlapRejectsFile(t *testing.T) {
	csv := zonesHeader +
		"plant-ot,OT,10.1.0.0/16,a\n" +
		"office-it,IT,10.1.2.0/24,b\n"
	reg, err := LoadZones(strings.NewReader(csv))
	if err == nil || reg != nil {
		t.Fatalf("reg=%v err=%v, want an overlap error and no register", reg, err)
	}
	if !strings.Contains(err.Error(), "lines 2 and 3") {
		t.Errorf("error %q does not name both lines", err)
	}

	// Positive control: the same rows with disjoint prefixes load.
	mustZones(t, zonesHeader+"plant-ot,OT,10.1.0.0/16,a\noffice-it,IT,10.2.0.0/24,b\n")
}

func TestLoadZones_OverlapInsideOneZone(t *testing.T) {
	_, err := LoadZones(strings.NewReader(zonesHeader + "plant-ot,OT,10.1.0.0/16 10.1.2.0/24,a\n"))
	if err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("err = %v, want an overlap error naming line 2", err)
	}
}

func TestZoneOf_PicksTheOneZone(t *testing.T) {
	reg := mustZones(t, twoZones)
	cases := []struct {
		ip   string
		zone string
	}{
		{"10.1.5.5", "plant-ot"},
		{"fd00::1", "plant-ot"},
		{"10.2.1.1", "office-it"},
		{"::ffff:10.2.1.1", "office-it"},
	}
	for _, c := range cases {
		z, ok := reg.ZoneOf(netip.MustParseAddr(c.ip))
		if !ok || z.ID != c.zone {
			t.Errorf("ZoneOf(%s) = %q, %v, want %q", c.ip, z.ID, ok, c.zone)
		}
	}
}

func TestZoneOf_NoZone(t *testing.T) {
	reg := mustZones(t, twoZones)
	for _, ip := range []string{"192.0.2.1", "fd01::1", "10.3.0.1"} {
		if z, ok := reg.ZoneOf(netip.MustParseAddr(ip)); ok {
			t.Errorf("ZoneOf(%s) = %q, want no zone", ip, z.ID)
		}
	}
	var nilReg *Register
	if _, ok := nilReg.ZoneOf(netip.MustParseAddr("10.1.5.5")); ok {
		t.Error("nil register gave a zone")
	}
}

func TestLoadZones_RejectsBadRows(t *testing.T) {
	cases := map[string]string{
		"lower case class":      "a,it,10.0.0.0/8,x",
		"empty zone id":         ",OT,10.0.0.0/8,x",
		"zone id with a space":  "a b,OT,10.0.0.0/8,x",
		"zone id with a slash":  "a/b,OT,10.0.0.0/8,x",
		"zone id 65 bytes":      strings.Repeat("a", 65) + ",OT,10.0.0.0/8,x",
		"unmasked prefix":       "a,OT,10.1.2.3/16,x",
		"IPv4-mapped prefix":    "a,OT,::ffff:10.0.0.0/104,x",
		"leading space cidrs":   "a,OT, 10.0.0.0/8,x",
		"trailing space cidrs":  "a,OT,10.0.0.0/8 ,x",
		"double space cidrs":    "a,OT,10.0.0.0/8  fd00::/64,x",
		"prefix without length": "a,OT,10.0.0.1,x",
		"empty cidrs":           "a,OT,,x",
		"65 prefixes":           "a,OT," + prefixCell(65) + ",x",
		"description 257 bytes": "a,OT,10.0.0.0/8," + strings.Repeat("d", 257),
		"two fields only":       "a,OT,10.0.0.0/8",
	}
	for name, row := range cases {
		reg, err := LoadZones(strings.NewReader(zonesHeader + row + "\n"))
		if err == nil || reg != nil {
			t.Errorf("%s: reg=%v err=%v, want rejection", name, reg, err)
		}
	}
	dup := zonesHeader + "a,OT,10.0.0.0/8,x\na,IT,11.0.0.0/8,y\n"
	if reg, err := LoadZones(strings.NewReader(dup)); err == nil || reg != nil {
		t.Errorf("duplicate zone_id: reg=%v err=%v, want rejection", reg, err)
	}
	header := "zone_id,class,cidrs,description\na,OT,10.0.0.0/8,x\n"
	if reg, err := LoadZones(strings.NewReader(header)); err == nil || reg != nil {
		t.Errorf("wrong header: reg=%v err=%v, want rejection", reg, err)
	}
}

func TestLoadZones_LimitsAcceptTheBound(t *testing.T) {
	// Positive control for the rejections above: the bounds themselves load.
	mustZones(t, zonesHeader+"a,OT,"+prefixCell(64)+",x\n")
	mustZones(t, zonesHeader+"a,OT,10.0.0.0/8,"+strings.Repeat("d", 256)+"\n")
	mustZones(t, zonesHeader+strings.Repeat("a", 64)+",OT,10.0.0.0/8,x\n")
	mustZones(t, zonesHeader+"z.-_9,IT,10.0.0.0/8,x\n")
}

func TestLoadZones_RowLimit(t *testing.T) {
	var over, atLimit strings.Builder
	over.WriteString(zonesHeader)
	atLimit.WriteString(zonesHeader)
	for i := range MaxRows + 1 {
		row := fmt.Sprintf("z%d,OT,10.%d.%d.0/24,x\n", i, i/256, i%256)
		over.WriteString(row)
		if i < MaxRows {
			atLimit.WriteString(row)
		}
	}
	if _, err := LoadZones(strings.NewReader(over.String())); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("MaxRows+1 rows: err = %v, want ErrTooLarge", err)
	}
	mustZones(t, atLimit.String())
}

func TestLoadZones_SizeLimit(t *testing.T) {
	huge := zonesHeader + strings.Repeat("a", MaxBytes)
	if _, err := LoadZones(strings.NewReader(huge)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversize file: err = %v, want ErrTooLarge", err)
	}
	// Positive control: a small file of the same shape loads.
	mustZones(t, zonesHeader+"a,OT,10.0.0.0/8,x\n")
}

func TestLoadConduits_UnknownZoneRejects(t *testing.T) {
	csv := conduitsHeader +
		"office-it,plant-ot,tcp,443,ok\n" +
		"plant-ot,historian,tcp,443,bad\n"
	reg := mustZones(t, twoZones)
	err := reg.LoadConduits(strings.NewReader(csv))
	if err == nil || !strings.Contains(err.Error(), "line 3") {
		t.Fatalf("err = %v, want an error naming line 3", err)
	}
	if reg.Declared("office-it", "plant-ot", "tcp", 443) {
		t.Fatal("a row before the bad row was kept")
	}

	// Positive control: the good row alone is declared.
	ok := mustZones(t, twoZones)
	mustConduits(t, ok, conduitsHeader+"office-it,plant-ot,tcp,443,ok\n")
	if !ok.Declared("office-it", "plant-ot", "tcp", 443) {
		t.Fatal("good conduit row not declared")
	}
}

func TestLoadConduits_BadPortRejects(t *testing.T) {
	for _, port := range []string{"0", "65536", "x", "", "+80", "-1", " 80"} {
		reg := mustZones(t, twoZones)
		if err := reg.LoadConduits(strings.NewReader(conduitsHeader + "office-it,plant-ot,tcp," + port + ",x\n")); err == nil {
			t.Errorf("port %q accepted, want rejection", port)
		}
	}
	// Positive control: the bounds load.
	for _, port := range []string{"1", "65535"} {
		reg := mustZones(t, twoZones)
		mustConduits(t, reg, conduitsHeader+"office-it,plant-ot,tcp,"+port+",x\n")
	}
}

func TestLoadConduits_BadProtocolRejects(t *testing.T) {
	for _, proto := range []string{"TCP", "icmp", "", "tcp "} {
		reg := mustZones(t, twoZones)
		if err := reg.LoadConduits(strings.NewReader(conduitsHeader + "office-it,plant-ot," + proto + ",443,x\n")); err == nil {
			t.Errorf("protocol %q accepted, want rejection", proto)
		}
	}
}

func TestDeclared_IsDirected(t *testing.T) {
	reg := mustZones(t, twoZones)
	mustConduits(t, reg, conduitsHeader+"office-it,plant-ot,tcp,443,ok\n")
	if !reg.Declared("office-it", "plant-ot", "tcp", 443) {
		t.Fatal("declared conduit not found")
	}
	for name, got := range map[string]bool{
		"reverse direction": reg.Declared("plant-ot", "office-it", "tcp", 443),
		"other protocol":    reg.Declared("office-it", "plant-ot", "udp", 443),
		"other port":        reg.Declared("office-it", "plant-ot", "tcp", 444),
	} {
		if got {
			t.Errorf("%s reported as declared", name)
		}
	}
	var nilReg *Register
	if nilReg.Declared("office-it", "plant-ot", "tcp", 443) {
		t.Error("nil register declared a conduit")
	}
}

func TestLoad_ErrorsCarryNoInput(t *testing.T) {
	hostile := "pl" + rightToLeftOverride + "ant"
	zonesCSV := zonesHeader +
		"plant-ot,OT,10.1.0.0/16,ok\n" +
		hostile + ",OT,10.2.0.0/16,bad\n"
	if !strings.Contains(zonesCSV, rightToLeftOverride) {
		t.Fatal("positive control: the hostile bytes are not in the input")
	}
	_, err := LoadZones(strings.NewReader(zonesCSV))
	if err == nil {
		t.Fatal("hostile zone_id accepted")
	}
	if strings.Contains(err.Error(), rightToLeftOverride) || strings.Contains(err.Error(), "plant") {
		t.Errorf("error %q carries input bytes", err)
	}
	if !strings.Contains(err.Error(), "line 3") || !strings.Contains(err.Error(), "zone_id") {
		t.Errorf("error %q does not name the line and column", err)
	}

	reg := mustZones(t, twoZones)
	conduitsCSV := conduitsHeader + hostile + ",office-it,tcp,443,x\n"
	if !strings.Contains(conduitsCSV, rightToLeftOverride) {
		t.Fatal("positive control: the hostile bytes are not in the input")
	}
	err = reg.LoadConduits(strings.NewReader(conduitsCSV))
	if err == nil {
		t.Fatal("hostile from_zone accepted")
	}
	if strings.Contains(err.Error(), rightToLeftOverride) || strings.Contains(err.Error(), "plant") {
		t.Errorf("error %q carries input bytes", err)
	}
}

func FuzzLoadZones(f *testing.F) {
	data, err := os.ReadFile("testdata/zones.csv")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(data)
	f.Add([]byte(zonesHeader + "a,OT,10.0.0.0/8 10.0.0.0/16,x\n"))
	f.Add([]byte(zonesHeader + "a,OT,::ffff:10.0.0.0/104,x\n"))
	f.Add([]byte(zonesHeader + "a,OT,10.0.0.0/8,x\nb,IT,11.0.0.0/8,y\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		reg, err := LoadZones(bytes.NewReader(data))
		if err != nil {
			return
		}
		// A register that loads has no overlapping prefixes, every prefix is
		// masked and unmapped, and each prefix address finds its own zone.
		for i, a := range reg.spans {
			if a.prefix != a.prefix.Masked() || a.prefix.Addr().Is4In6() {
				t.Fatalf("prefix %v is not masked or is IPv4-mapped", a.prefix)
			}
			for _, b := range reg.spans[i+1:] {
				if a.prefix.Overlaps(b.prefix) {
					t.Fatalf("prefixes %v and %v overlap", a.prefix, b.prefix)
				}
			}
			z, ok := reg.ZoneOf(a.prefix.Addr())
			if !ok || z.ID != a.zoneID {
				t.Fatalf("ZoneOf(%v) = %q, %v, want %q", a.prefix.Addr(), z.ID, ok, a.zoneID)
			}
		}
	})
}

func FuzzLoadConduits(f *testing.F) {
	data, err := os.ReadFile("testdata/conduits.csv")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(data)
	f.Add([]byte(conduitsHeader + "plant-ot,office-it,udp,53,x\n"))
	f.Add([]byte(conduitsHeader + "plant-ot,nowhere,tcp,1,x\n"))
	f.Add([]byte(conduitsHeader + "plant-ot,office-it,tcp,65536,x\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		reg := mustZones(t, twoZones)
		before := len(reg.conduits)
		if err := reg.LoadConduits(bytes.NewReader(data)); err != nil {
			if len(reg.conduits) != before {
				t.Fatal("a rejected file added conduits")
			}
			return
		}
		// A file that loads names only known zones and only ports 1 to 65535.
		for k := range reg.conduits {
			if _, ok := reg.zones[k.from]; !ok {
				t.Fatalf("conduit from unknown zone %q", k.from)
			}
			if _, ok := reg.zones[k.to]; !ok {
				t.Fatalf("conduit to unknown zone %q", k.to)
			}
			if k.port == 0 {
				t.Fatal("conduit with port 0")
			}
		}
	})
}

func TestZones_SortedCopy(t *testing.T) {
	reg := mustZones(t, twoZones)
	got := reg.Zones()
	if len(got) != 2 || got[0].ID != "office-it" || got[1].ID != "plant-ot" {
		t.Fatalf("Zones() = %+v, want office-it then plant-ot", got)
	}
	if got[1].Class != asset.ClassOT || len(got[1].Prefixes) != 2 {
		t.Errorf("zone plant-ot = %+v", got[1])
	}
	// The copy is the caller's: a change does not reach the register.
	got[1].Prefixes[0] = netip.MustParsePrefix("203.0.113.0/24")
	got[0] = Zone{ID: "changed"}
	again := reg.Zones()
	if again[0].ID != "office-it" || again[1].Prefixes[0] != netip.MustParsePrefix("10.1.0.0/16") {
		t.Errorf("Zones() after a caller change = %+v", again)
	}
	var nilReg *Register
	if z := nilReg.Zones(); len(z) != 0 {
		t.Errorf("nil register Zones() = %v", z)
	}
}

func TestConduits_SortedCopy(t *testing.T) {
	reg := mustZones(t, twoZones)
	if c := reg.Conduits(); len(c) != 0 {
		t.Fatalf("Conduits() before any load = %v", c)
	}
	mustConduits(t, reg, conduitsHeader+
		"plant-ot,office-it,udp,514,Example log feed\n"+
		"office-it,plant-ot,tcp,443,Example historian sync\n"+
		"office-it,plant-ot,tcp,102,Example engineering\n")
	got := reg.Conduits()
	want := []Conduit{
		{From: "office-it", To: "plant-ot", Proto: "tcp", Port: 102, Description: "Example engineering"},
		{From: "office-it", To: "plant-ot", Proto: "tcp", Port: 443, Description: "Example historian sync"},
		{From: "plant-ot", To: "office-it", Proto: "udp", Port: 514, Description: "Example log feed"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("Conduits() = %+v, want %+v", got, want)
	}
	got[0].Port = 9
	if again := reg.Conduits(); !slices.Equal(again, want) {
		t.Errorf("Conduits() after a caller change = %+v", again)
	}
	var nilReg *Register
	if c := nilReg.Conduits(); len(c) != 0 {
		t.Errorf("nil register Conduits() = %v", c)
	}
}
