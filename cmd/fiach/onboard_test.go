package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/oit-cyber/fiach/internal/approval"
	"github.com/oit-cyber/fiach/internal/envelope"
	"github.com/oit-cyber/fiach/internal/release"
	"github.com/oit-cyber/fiach/internal/sshsig/sshsigtest"
	"github.com/oit-cyber/fiach/internal/trust"
)

// obEnv is one onboarding folder with a release key that the test owns.
type obEnv struct {
	dir        string
	releasePub ed25519.PublicKey
	releasePrv ed25519.PrivateKey
}

func newObEnv(t *testing.T) obEnv {
	t.Helper()
	prv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	pub := prv.Public().(ed25519.PublicKey) //nolint:errcheck // ed25519 returns this type
	old := releaseKey
	releaseKey = func() (ed25519.PublicKey, error) { return pub, nil }
	t.Cleanup(func() { releaseKey = old })
	return obEnv{dir: t.TempDir(), releasePub: pub, releasePrv: prv}
}

func (e obEnv) path(name string) string { return filepath.Join(e.dir, name) }

// obRun runs the CLI and fails the test unless it exits 0.
func obRun(t *testing.T, args ...string) string {
	t.Helper()
	code, stdout, stderr := runCLI(args)
	if code != exitClean {
		t.Fatalf("%v: exit %d, stderr %q", args, code, stderr)
	}
	return stdout
}

// custodian makes the custodian key file and returns the public key hex.
func (e obEnv) custodian(t *testing.T) string {
	t.Helper()
	line := strings.TrimSpace(obRun(t, "keygen", "-custodian", "-out", e.path("custodian.key")))
	parts := strings.Split(line, ",")
	if len(parts) != 3 || parts[0] != "custodian_key" {
		t.Fatalf("custodian line %q", line)
	}
	return parts[1]
}

// record makes customer.json and signs it as the release holder does.
func (e obEnv) record(t *testing.T, custodianHex string) {
	t.Helper()
	obRun(t, "customer", "make", "-id", "acme-water", "-name", "Acme Water", "-custodian-key", custodianHex, "-out", e.path("customer.json"))
	e.signRecord(t, e.releasePrv)
}

func (e obEnv) signRecord(t *testing.T, prv ed25519.PrivateKey) {
	t.Helper()
	raw := readFile(t, e.path("customer.json"))
	sig := sshsigtest.Sign(t, prv, trust.RecordNamespace, raw)
	if err := os.WriteFile(e.path("customer.json.sig"), sig, 0o600); err != nil {
		t.Fatal(err)
	}
}

// person makes a key file and returns the people add flags for it.
func (e obEnv) person(t *testing.T, file, name, roles string) []string {
	t.Helper()
	row := strings.TrimSpace(obRun(t, "keygen", "-out", e.path(file), "-person", name, "-roles", roles))
	f := strings.Split(row, ",")
	return []string{"-key-id", f[0], "-person", f[1], "-roles", f[2], "-public-key", f[3]}
}

func (e obEnv) peopleInit(t *testing.T) {
	t.Helper()
	logLine := strings.TrimSpace(obRun(t, "keygen", "-log", "-out", e.path("log.key")))
	logHex := strings.TrimPrefix(logLine, "log_key,")
	obRun(t, "people", "init", "-customer", e.path("customer.json"), "-log-key", logHex, "-out", e.path("people.csv"))
}

func (e obEnv) add(t *testing.T, flags []string) {
	t.Helper()
	obRun(t, append([]string{"people", "add", "-people", e.path("people.csv")}, flags...)...)
}

// ready runs the onboarding up to a people list with one person.
func (e obEnv) ready(t *testing.T) {
	t.Helper()
	e.record(t, e.custodian(t))
	e.peopleInit(t)
	e.add(t, e.person(t, "op.key", "Olive Operator", "operator"))
}

func fileState(t *testing.T, paths ...string) map[string]string {
	t.Helper()
	m := map[string]string{}
	for _, p := range paths {
		b, err := os.ReadFile(p) //nolint:gosec // G304: test paths.
		if errors.Is(err, os.ErrNotExist) {
			m[p] = "<absent>"
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		m[p] = string(b)
	}
	return m
}

func sameState(t *testing.T, before, after map[string]string) {
	t.Helper()
	for p, b := range before {
		if after[p] != b {
			t.Errorf("%s changed", filepath.Base(p))
		}
	}
}

func obNames(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var n []string
	for _, e := range ents {
		n = append(n, e.Name())
	}
	return n
}

func TestKeygen_Custodian(t *testing.T) {
	e := newObEnv(t)
	pubHex := e.custodian(t)
	seedHex := strings.TrimSpace(string(readFile(t, e.path("custodian.key"))))
	seed, err := hex.DecodeString(seedHex)
	if err != nil || len(seed) != ed25519.SeedSize {
		t.Fatalf("seed file %q", seedHex)
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey) //nolint:errcheck // ed25519 returns this type
	if hex.EncodeToString(pub) != pubHex {
		t.Fatal("printed key is not the seed's key")
	}
	st, err := os.Stat(e.path("custodian.key"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v err %v", st.Mode(), err)
	}
	_, out, _ := runCLI([]string{"keygen", "-custodian", "-out", e.path("c2.key")})
	if want := "custodian_key," + hex.EncodeToString(readPub(t, e.path("c2.key"))) + "," + envelope.KeyID(readPub(t, e.path("c2.key"))) + "\n"; out != want {
		t.Fatalf("line %q want %q", out, want)
	}
}

func readPub(t *testing.T, keyFile string) ed25519.PublicKey {
	t.Helper()
	seed, err := hex.DecodeString(strings.TrimSpace(string(readFile(t, keyFile))))
	if err != nil {
		t.Fatal(err)
	}
	return ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey) //nolint:errcheck // ed25519 returns this type
}

func TestKeygen_CustodianUsage(t *testing.T) {
	e := newObEnv(t)
	cases := map[string][]string{
		"with -person":   {"-custodian", "-person", "Olive", "-roles", "operator"},
		"with -roles":    {"-custodian", "-roles", "operator"},
		"with -log":      {"-custodian", "-log"},
		"with -customer": {"-custodian", "-customer", "acme"},
	}
	for name, extra := range cases {
		t.Run(name, func(t *testing.T) {
			out := e.path(strings.ReplaceAll(name, " ", "_") + ".key")
			code, _, _ := runCLI(append([]string{"keygen", "-out", out}, extra...))
			if code != exitUsage {
				t.Fatalf("exit %d, want %d", code, exitUsage)
			}
			if _, err := os.Stat(out); err == nil {
				t.Fatal("key file exists after a usage error")
			}
		})
	}
	// Positive control: the same command without the extra flag works.
	if code, _, _ := runCLI([]string{"keygen", "-custodian", "-out", e.path("ok.key")}); code != exitClean {
		t.Fatalf("control exit %d", code)
	}
}

func TestCustomerMake(t *testing.T) {
	e := newObEnv(t)
	pubHex := e.custodian(t)
	out := e.path("customer.json")
	obRun(t, "customer", "make", "-id", "acme-water", "-name", "Acme Water", "-custodian-key", pubHex, "-out", out)
	pub, err := hex.DecodeString(pubHex)
	if err != nil {
		t.Fatal(err)
	}
	want, err := trust.MakeRecord("acme-water", "Acme Water", pub, fixedNow())
	if err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, out); !bytes.Equal(got, want) {
		t.Fatalf("record %q want %q", got, want)
	}
	if _, err := os.Stat(out + ".sig"); err == nil {
		t.Fatal("customer make wrote a signature")
	}
}

func TestCustomerMake_Refusals(t *testing.T) {
	e := newObEnv(t)
	pubHex := e.custodian(t)
	base := func(id, name, key, out string) []string {
		return []string{"customer", "make", "-id", id, "-name", name, "-custodian-key", key, "-out", out}
	}
	cases := []struct {
		name string
		args []string
		code int
	}{
		{"bad id", base("Acme_Water", "Acme", pubHex, e.path("a.json")), exitError},
		{"non-ASCII name", base("acme", "Acmé", pubHex, e.path("b.json")), exitError},
		{"short key", base("acme", "Acme", pubHex[:62], e.path("c.json")), exitError},
		{"upper-case key", base("acme", "Acme", strings.ToUpper(pubHex), e.path("d.json")), exitError},
		{"no id", base("", "Acme", pubHex, e.path("e.json")), exitUsage},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, stdout, stderr := runCLI(c.args)
			if code != c.code {
				t.Fatalf("exit %d, want %d, stderr %q", code, c.code, stderr)
			}
			if stdout != "" {
				t.Fatalf("stdout %q", stdout)
			}
			if _, err := os.Stat(c.args[len(c.args)-1]); err == nil {
				t.Fatal("output file exists after a refusal")
			}
		})
	}
	// Positive control: the same shape with good values writes the file.
	good := base("acme", "Acme", pubHex, e.path("good.json"))
	if code, _, stderr := runCLI(good); code != exitClean {
		t.Fatalf("control exit %d: %s", code, stderr)
	}
	// Refuses to replace: the file stays byte for byte.
	before := fileState(t, e.path("good.json"))
	if code, _, _ := runCLI(base("other", "Other", pubHex, e.path("good.json"))); code != exitError {
		t.Fatalf("exit %d, want %d", code, exitError)
	}
	sameState(t, before, fileState(t, e.path("good.json")))
}

func TestPeopleInit(t *testing.T) {
	e := newObEnv(t)
	e.record(t, e.custodian(t))
	e.peopleInit(t)
	raw := readFile(t, e.path("people.csv"))
	logKey := strings.TrimPrefix(strings.SplitN(string(raw), "\n", 3)[1], "log_key,")
	want := "format,fiach.people.v1\nlog_key," + logKey + "\nkey_id,person,roles,public_key_hex\n"
	if string(raw) != want || len(logKey) != 64 {
		t.Fatalf("list %q", raw)
	}
}

func TestPeopleInit_Refusals(t *testing.T) {
	e := newObEnv(t)
	e.record(t, e.custodian(t))
	logHex := strings.Repeat("ab", 32)
	args := func(out string) []string {
		return []string{"people", "init", "-customer", e.path("customer.json"), "-log-key", logHex, "-out", out}
	}
	t.Run("record signed by another key", func(t *testing.T) {
		good := readFile(t, e.path("customer.json.sig"))
		_, other, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		e.signRecord(t, other)
		t.Cleanup(func() {
			if err := os.WriteFile(e.path("customer.json.sig"), good, 0o600); err != nil {
				t.Fatal(err)
			}
		})
		if code, _, _ := runCLI(args(e.path("l1.csv"))); code != exitError {
			t.Fatalf("exit %d", code)
		}
		if _, err := os.Stat(e.path("l1.csv")); err == nil {
			t.Fatal("list written")
		}
	})
	t.Run("missing record signature", func(t *testing.T) {
		good := readFile(t, e.path("customer.json.sig"))
		if err := os.Remove(e.path("customer.json.sig")); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := os.WriteFile(e.path("customer.json.sig"), good, 0o600); err != nil {
				t.Fatal(err)
			}
		})
		if code, _, _ := runCLI(args(e.path("l2.csv"))); code != exitError {
			t.Fatalf("exit %d", code)
		}
		if _, err := os.Stat(e.path("l2.csv")); err == nil {
			t.Fatal("list written")
		}
	})
	t.Run("bad log key", func(t *testing.T) {
		a := args(e.path("l3.csv"))
		a[5] = "xyz"
		if code, _, _ := runCLI(a); code != exitError {
			t.Fatalf("exit %d", code)
		}
		if _, err := os.Stat(e.path("l3.csv")); err == nil {
			t.Fatal("list written")
		}
	})
	// Positive control and no-replace.
	if code, _, stderr := runCLI(args(e.path("ok.csv"))); code != exitClean {
		t.Fatalf("control exit %d: %s", code, stderr)
	}
	before := fileState(t, e.path("ok.csv"))
	if code, _, _ := runCLI(args(e.path("ok.csv"))); code != exitError {
		t.Fatalf("exit %d", code)
	}
	sameState(t, before, fileState(t, e.path("ok.csv")))
}

func TestPeopleAdd(t *testing.T) {
	e := newObEnv(t)
	e.record(t, e.custodian(t))
	e.peopleInit(t)
	e.add(t, e.person(t, "op.key", "Olive Operator", "operator"))
	e.add(t, e.person(t, "ap.key", "Ada Approver", "approver"))
	p, err := approval.LoadPeople(bytes.NewReader(readFile(t, e.path("people.csv"))))
	if err != nil {
		t.Fatal(err)
	}
	opID := envelope.KeyID(readPub(t, e.path("op.key")))
	if who, ok := p.Key(opID); !ok || who.Name != "Olive Operator" {
		t.Fatalf("operator row missing: %+v", who)
	}
	for _, n := range obNames(t, e.dir) {
		if strings.Contains(n, "tmp") || strings.HasPrefix(n, ".people") {
			t.Fatalf("temporary file left: %s", n)
		}
	}
}

func TestPeopleAdd_Refusals(t *testing.T) {
	e := newObEnv(t)
	e.ready(t)
	L := e.path("people.csv")
	good := e.person(t, "ap.key", "Ada Approver", "approver")
	with := func(i int, v string) []string {
		c := append([]string(nil), good...)
		c[i] = v
		return c
	}
	cases := map[string][]string{
		"double space":  with(3, "Ada  Approver"),
		"bad roles":     with(5, "boss"),
		"key id wrong":  with(1, "0000000000000000"),
		"short pub key": with(7, good[7][:60]),
		"newline name":  with(3, "Ada\nApprover"),
	}
	for name, flags := range cases {
		t.Run(name, func(t *testing.T) {
			before := fileState(t, L)
			names := obNames(t, e.dir)
			code, _, _ := runCLI(append([]string{"people", "add", "-people", L}, flags...))
			if code != exitError && code != exitUsage {
				t.Fatalf("exit %d", code)
			}
			sameState(t, before, fileState(t, L))
			if got := obNames(t, e.dir); strings.Join(got, ",") != strings.Join(names, ",") {
				t.Fatalf("folder changed: %v -> %v", names, got)
			}
		})
	}
	t.Run("duplicate key", func(t *testing.T) {
		e.add(t, good)
		before := fileState(t, L)
		if code, _, _ := runCLI(append([]string{"people", "add", "-people", L}, good...)); code != exitError {
			t.Fatalf("exit %d", code)
		}
		sameState(t, before, fileState(t, L))
	})
	t.Run("signed list", func(t *testing.T) {
		obRun(t, "people", "sign", "-people", L, "-customer", e.path("customer.json"), "-key", e.path("custodian.key"))
		before := fileState(t, L, L+".sig")
		names := obNames(t, e.dir)
		extra := e.person(t, "x.key", "Xavier Extra", "operator")
		names = append(names, "x.key")
		code, _, _ := runCLI(append([]string{"people", "add", "-people", L}, extra...))
		if code != exitError {
			t.Fatalf("exit %d", code)
		}
		sameState(t, before, fileState(t, L, L+".sig"))
		if got := obNames(t, e.dir); strings.Join(got, ",") != strings.Join(names, ",") {
			t.Fatalf("folder changed: %v want %v", got, names)
		}
		// Positive control: with the signature gone, the same row is added.
		if err := os.Remove(L + ".sig"); err != nil {
			t.Fatal(err)
		}
		if code, _, stderr := runCLI(append([]string{"people", "add", "-people", L}, extra...)); code != exitClean {
			t.Fatalf("control exit %d: %s", code, stderr)
		}
		if string(readFile(t, L)) == before[L] {
			t.Fatal("control did not change the list")
		}
	})
}

func TestPeopleAdd_NoList(t *testing.T) {
	e := newObEnv(t)
	flags := e.person(t, "op.key", "Olive Operator", "operator")
	code, _, _ := runCLI(append([]string{"people", "add", "-people", e.path("none.csv")}, flags...))
	if code != exitError {
		t.Fatalf("exit %d", code)
	}
	if _, err := os.Stat(e.path("none.csv")); err == nil {
		t.Fatal("list created")
	}
}

func TestPeopleSign(t *testing.T) {
	e := newObEnv(t)
	e.ready(t)
	L := e.path("people.csv")
	obRun(t, "people", "sign", "-people", L, "-customer", e.path("customer.json"), "-key", e.path("custodian.key"))
	if _, err := loadChain(L, e.path("customer.json")); err != nil {
		t.Fatalf("loadChain: %v", err)
	}
	st, err := os.Stat(L + ".sig")
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("sig mode %v err %v", st.Mode(), err)
	}
}

func TestPeopleSign_Refusals(t *testing.T) {
	e := newObEnv(t)
	e.ready(t)
	L := e.path("people.csv")
	args := func(key string) []string {
		return []string{"people", "sign", "-people", L, "-customer", e.path("customer.json"), "-key", key}
	}
	t.Run("operator key", func(t *testing.T) {
		before := fileState(t, L, L+".sig")
		if code, _, _ := runCLI(args(e.path("op.key"))); code != exitError {
			t.Fatalf("exit %d", code)
		}
		sameState(t, before, fileState(t, L, L+".sig"))
	})
	t.Run("unsigned record", func(t *testing.T) {
		good := readFile(t, e.path("customer.json.sig"))
		if err := os.Remove(e.path("customer.json.sig")); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := os.WriteFile(e.path("customer.json.sig"), good, 0o600); err != nil {
				t.Fatal(err)
			}
		}()
		if code, _, _ := runCLI(args(e.path("custodian.key"))); code != exitError {
			t.Fatalf("exit %d", code)
		}
		if _, err := os.Stat(L + ".sig"); err == nil {
			t.Fatal("signature written")
		}
	})
	// Positive control, then no-replace.
	if code, _, stderr := runCLI(args(e.path("custodian.key"))); code != exitClean {
		t.Fatalf("control exit %d: %s", code, stderr)
	}
	before := fileState(t, L, L+".sig")
	if code, _, _ := runCLI(args(e.path("custodian.key"))); code != exitError {
		t.Fatalf("exit %d", code)
	}
	sameState(t, before, fileState(t, L, L+".sig"))
}

func TestLoadChain_Refusals(t *testing.T) {
	e := newObEnv(t)
	e.ready(t)
	L, R := e.path("people.csv"), e.path("customer.json")
	obRun(t, "people", "sign", "-people", L, "-customer", R, "-key", e.path("custodian.key"))
	if _, err := loadChain(L, R); err != nil {
		t.Fatalf("control: %v", err)
	}
	t.Run("missing people sig", func(t *testing.T) {
		good := readFile(t, L+".sig")
		if err := os.Remove(L + ".sig"); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := os.WriteFile(L+".sig", good, 0o600); err != nil {
				t.Fatal(err)
			}
		}()
		if _, err := loadChain(L, R); err == nil {
			t.Fatal("loaded")
		}
	})
	t.Run("record over the size limit", func(t *testing.T) {
		big := e.path("big.json")
		if err := os.WriteFile(big, bytes.Repeat([]byte("x"), trust.MaxRecordBytes+1), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(big+".sig", []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := loadChain(L, big)
		if err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("err %v", err)
		}
	})
	t.Run("record signature over the size limit", func(t *testing.T) {
		big := e.path("bigsig.json")
		if err := os.WriteFile(big, readFile(t, R), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(big+".sig", bytes.Repeat([]byte("x"), maxSigBytes+1), 0o600); err != nil {
			t.Fatal(err)
		}
		_, _, err := loadRecord(big)
		if err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("err %v", err)
		}
	})
	t.Run("people over the size limit", func(t *testing.T) {
		big := e.path("bigpeople.csv")
		if err := os.WriteFile(big, bytes.Repeat([]byte("x"), approval.MaxPeopleBytes+1), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(big+".sig", []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := loadChain(big, R)
		if err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("err %v", err)
		}
	})
	t.Run("changed people bytes", func(t *testing.T) {
		raw := readFile(t, L)
		if err := os.WriteFile(L, append(raw, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := os.WriteFile(L, raw, 0o600); err != nil {
				t.Fatal(err)
			}
		}()
		if _, err := loadChain(L, R); !errors.Is(err, trust.ErrPeopleChanged) {
			t.Fatalf("err %v", err)
		}
	})
	t.Run("no release key", func(t *testing.T) {
		old := releaseKey
		releaseKey = func() (ed25519.PublicKey, error) { return nil, release.ErrNoKey }
		defer func() { releaseKey = old }()
		_, err := loadChain(L, R)
		if err == nil || err.Error() != "this build has no release key" {
			t.Fatalf("err %v", err)
		}
		code, _, stderr := runCLI([]string{"people", "init", "-customer", R, "-log-key", strings.Repeat("ab", 32), "-out", e.path("nokey.csv")})
		if code != exitError || !strings.Contains(stderr, "this build has no release key") {
			t.Fatalf("exit %d stderr %q", code, stderr)
		}
	})
}

func TestOnboarding_EndToEnd(t *testing.T) {
	e := newObEnv(t)
	pubHex := e.custodian(t)
	e.record(t, pubHex)
	e.peopleInit(t)
	e.add(t, e.person(t, "op.key", "Olive Operator", "operator"))
	e.add(t, e.person(t, "ap.key", "Ada Approver", "approver"))
	obRun(t, "people", "sign", "-people", e.path("people.csv"), "-customer", e.path("customer.json"), "-key", e.path("custodian.key"))

	read := func(n string) []byte { return readFile(t, e.path(n)) }
	c, err := trust.Load(read("people.csv"), read("people.csv.sig"), read("customer.json"), read("customer.json.sig"), e.releasePub)
	if err != nil {
		t.Fatal(err)
	}
	if c.Customer.CustomerID != "acme-water" || c.Customer.CustodianPublicKey != pubHex {
		t.Fatalf("record %+v", c.Customer)
	}
	if _, ok := c.People.Key(envelope.KeyID(readPub(t, e.path("ap.key")))); !ok {
		t.Fatal("approver missing")
	}
	// The command loader gives the same chain.
	c2, err := loadChain(e.path("people.csv"), e.path("customer.json"))
	if err != nil || c2.RecordSHA256 != c.RecordSHA256 {
		t.Fatalf("loadChain: %v", err)
	}
}

func TestOnboardUsageErrors(t *testing.T) {
	cases := map[string][]string{
		"customer alone":       {"customer"},
		"customer unknown":     {"customer", "sign"},
		"people alone":         {"people"},
		"people unknown":       {"people", "remove"},
		"customer make extra":  {"customer", "make", "-id", "a", "-name", "b", "-custodian-key", strings.Repeat("a", 64), "-out", "x", "extra"},
		"people add no person": {"people", "add", "-people", "L", "-key-id", "k", "-roles", "operator", "-public-key", "p"},
		"people sign no key":   {"people", "sign", "-people", "L", "-customer", "R"},
		"people init no out":   {"people", "init", "-customer", "R", "-log-key", "k"},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			if code, _, _ := runCLI(args); code != exitUsage {
				t.Fatalf("exit %d, want %d", code, exitUsage)
			}
		})
	}
}
