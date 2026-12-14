package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// cveArgRe finds the value of each CVE flag in a command line.
var cveArgRe = regexp.MustCompile(`-(cve|cve-sig|aliases) (\S+)`)

// cveArgsOutsideKit returns each CVE flag value that does not name the kit
// folder. The kit README runs the commands in the case folder, and the cve
// folder is in the kit folder, so a bare "cve/..." names a missing file.
func cveArgsOutsideKit(readme string) (bad []string, found int) {
	for _, m := range cveArgRe.FindAllStringSubmatch(readme, -1) {
		found++
		if !strings.HasPrefix(m[2], "KIT/cve/") {
			bad = append(bad, m[0])
		}
	}
	return bad, found
}

func TestKitReadme_CVEFilesAreInTheKitFolder(t *testing.T) {
	data, err := os.ReadFile("../../packaging/README.txt")
	if err != nil {
		t.Fatal(err)
	}
	readme := string(data)
	bad, found := cveArgsOutsideKit(readme)
	if found < 3 {
		t.Fatalf("found %d CVE flags in the README, want at least 3", found)
	}
	if len(bad) != 0 {
		t.Errorf("the README gives CVE files outside the kit folder: %q", bad)
	}
	if !strings.Contains(readme, "KIT is the path of the kit folder") {
		t.Error("the README does not say what KIT is")
	}
	// Positive control: a bare cve/ path is caught.
	if bad, _ := cveArgsOutsideKit("-cve cve/cve.jsonl.gz"); len(bad) != 1 {
		t.Error("control: a bare cve/ path passed")
	}
}

// The approver's guard against an old signed inventory is the customer's
// asset register, not the inventory hash in the change ticket. The README
// wraps its text, so the checks read it with each run of white space as one
// space.
func TestReadme_ApproverChecksTheRegister(t *testing.T) {
	data, err := os.ReadFile("../../packaging/README.txt")
	if err != nil {
		t.Fatal(err)
	}
	readme := strings.Join(strings.Fields(string(data)), " ")
	for _, want := range []string{
		"Asset register check",
		"asset_id column holds the asset ID of the customer's asset register",
		"Refuse to approve if the register does not hold that asset",
		"the register must give the same host name as the fqdn on that line",
	} {
		if !strings.Contains(readme, want) {
			t.Errorf("the README lacks %q", want)
		}
	}
	// Positive control for the absence check: the old text is found when it
	// is there, so the check below can fail.
	const old = `Refuse to approve if "Inventory SHA-256" differs`
	if !strings.Contains(strings.Join(strings.Fields(`Refuse to approve if
     "Inventory SHA-256" differs`), " "), old) {
		t.Fatal("control: the normalised old text does not match")
	}
	if strings.Contains(readme, old) {
		t.Errorf("the README still makes the inventory hash the guard: %q", old)
	}
}
