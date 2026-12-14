package plan

import (
	"slices"
	"strings"
	"testing"

	"github.com/oit-cyber/fiach/internal/asset"
)

// registerCSV holds one row for each case the approver can meet: an IT asset
// in scope, critical and not, plus the rows CheckAsset refuses.
const registerCSV = `asset_id,client_id,fqdn,zone_class,critical,in_scope,host_id
WS-ENG-03,C.aabbccddeeff0013,ws-eng-03.corp.example,IT,no,yes,
WS-OFF-17,C.aabbccddeeff0011,ws-off-17.corp.example,IT,yes,yes,
PLC-01,,plc-01.plant.example,OT,yes,yes,
LAP-02,C.1122334455667788,lap-02.corp.example,IT,no,no,
`

func registerInventory(t *testing.T) *asset.Inventory {
	t.Helper()
	inv, rej, err := asset.Load(strings.NewReader(registerCSV))
	if err != nil || len(rej) != 0 {
		t.Fatalf("inventory: %v %v", err, rej)
	}
	return inv
}

// approvable is an item that CheckAsset accepts for an IT row. It carries no
// concerns, so a critical value can only come from the inventory row.
func approvable(id string) Item {
	return Item{AssetID: id, AssetClass: ClassIT, Verdict: "needs-approval"}
}

func TestRegisterCheck_Lines(t *testing.T) {
	got, err := RegisterCheck(approvable("WS-ENG-03"), registerInventory(t))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"Asset register check (refuse to approve on any difference):",
		`  asset "WS-ENG-03" (fqdn "ws-eng-03.corp.example"): class IT, in scope, critical no`,
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q\nwant %q", got, want)
	}
}

// The approver compares the row the operator's inventory holds with the
// register, so critical comes from that row, not from the plan's concerns.
func TestRegisterCheck_Critical(t *testing.T) {
	got, err := RegisterCheck(approvable("WS-OFF-17"), registerInventory(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[1] != `  asset "WS-OFF-17" (fqdn "ws-off-17.corp.example"): class IT, in scope, critical yes` {
		t.Fatalf("got %q", got)
	}
}

// A checklist must never print for an item that approve refuses: the line
// would read as approvable. Each case gives the CheckAsset error unchanged.
func TestRegisterCheck_RefusesWhatCheckAssetRefuses(t *testing.T) {
	inv := registerInventory(t)
	refused := approvable("WS-ENG-03")
	refused.Verdict = "refuse"
	for name, it := range map[string]Item{
		"OT row":           approvable("PLC-01"),
		"out of scope":     approvable("LAP-02"),
		"unknown asset":    approvable("NOPE-9"),
		"refused item":     refused,
		"hostile asset ID": approvable("WS\nX\u202eY"),
	} {
		want := CheckAsset(it, inv)
		if want == nil {
			t.Fatalf("%s: setup: CheckAsset accepts the item", name)
		}
		lines, err := RegisterCheck(it, inv)
		if err == nil || err.Error() != want.Error() {
			t.Errorf("%s: err %v, want %v", name, err, want)
		}
		if lines != nil {
			t.Errorf("%s: lines %q, want none", name, lines)
		}
	}
	// Positive control: the same inventory gives lines for an approvable item,
	// so the nil results above come from the refusal.
	if lines, err := RegisterCheck(approvable("WS-ENG-03"), inv); err != nil || len(lines) == 0 {
		t.Fatalf("control: %q %v", lines, err)
	}
}
