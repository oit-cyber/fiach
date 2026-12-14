package main

import (
	"os"
	"strings"
	"testing"

	"github.com/oit-cyber/fiach/internal/trust"
)

// inventoryCopy copies the shared fixture inventory into the env directory.
// A .sig beside the shared file would leak into other tests.
func inventoryCopy(t *testing.T, e obEnv) string {
	t.Helper()
	p := e.path("inventory.csv")
	if err := os.WriteFile(p, readFile(t, fixtureInv), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// signInventory signs the inventory at path with the custodian key of e.
// e must hold a custodian key and a signed customer record (see ready).
func signInventory(t *testing.T, e obEnv, path string) {
	t.Helper()
	obRun(t, "inventory", "sign", "-inventory", path, "-customer", e.path("customer.json"), "-key", e.path("custodian.key"))
}

func TestInventorySign_WritesSig(t *testing.T) {
	e := newObEnv(t)
	e.ready(t)
	inv := inventoryCopy(t, e)
	code, stdout, stderr := runCLI([]string{"inventory", "sign", "-inventory", inv, "-customer", e.path("customer.json"), "-key", e.path("custodian.key")})
	if code != exitClean {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	if !strings.Contains(stdout, "Signed the inventory") || !strings.Contains(stdout, "acme-water") {
		t.Errorf("stdout %q", stdout)
	}
	raw, sig := readFile(t, inv), readFile(t, inv+".sig")
	key, err := builtinKey()
	if err != nil {
		t.Fatal(err)
	}
	rec, _, err := trust.LoadRecord(readFile(t, e.path("customer.json")), readFile(t, e.path("customer.json.sig")), key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := trust.LoadInventory(raw, sig, rec); err != nil {
		t.Errorf("LoadInventory refuses the pair: %v", err)
	}
}

func TestInventorySign_RefusesExistingSig(t *testing.T) {
	e := newObEnv(t)
	e.ready(t)
	inv := inventoryCopy(t, e)
	signInventory(t, e, inv)
	first := readFile(t, inv+".sig")
	code, _, stderr := runCLI([]string{"inventory", "sign", "-inventory", inv, "-customer", e.path("customer.json"), "-key", e.path("custodian.key")})
	if code != exitError {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	if !strings.Contains(stderr, `"`+inv+`.sig"`) {
		t.Errorf("stderr %q does not name the .sig file", stderr)
	}
	if string(readFile(t, inv+".sig")) != string(first) {
		t.Error("the .sig file changed")
	}
}

func TestInventorySign_RefusesOperatorKey(t *testing.T) {
	e := newObEnv(t)
	e.ready(t)
	inv := inventoryCopy(t, e)
	code, _, stderr := runCLI([]string{"inventory", "sign", "-inventory", inv, "-customer", e.path("customer.json"), "-key", e.path("op.key")})
	if code != exitError {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	if _, err := os.Lstat(inv + ".sig"); err == nil {
		t.Error("the operator key wrote a .sig file")
	}
}

func TestInventorySign_Usage(t *testing.T) {
	e := newObEnv(t)
	e.ready(t)
	inv := inventoryCopy(t, e)
	good := []string{"-inventory", inv, "-customer", e.path("customer.json"), "-key", e.path("custodian.key")}
	for name, args := range map[string][]string{
		"no flags":      {"inventory", "sign"},
		"extra arg":     append(append([]string{"inventory", "sign"}, good...), "extra"),
		"unknown sub":   {"inventory", "frobnicate"},
		"no subcommand": {"inventory"},
	} {
		if code, _, _ := runCLI(args); code != exitUsage {
			t.Errorf("%s: exit %d, want %d", name, code, exitUsage)
		}
	}
}
