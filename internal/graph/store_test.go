package graph

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/dd0wney/graphdb/pkg/storage"

	"github.com/oit-cyber/fiach/internal/actionlog"
)

const marker = "fiach-marker-7d1f"

// secretStrings are the strings that must never reach disk in clear: a value,
// a label, two property names and the tenant ID.
var secretStrings = []string{marker, LabelHost, "name", "key", "cust-a"}

func testKey(b byte) [32]byte {
	var k [32]byte
	for i := range k {
		k[i] = b + byte(i)
	}
	return k
}

func putHost(t *testing.T, s *Store, name string) {
	t.Helper()
	_, _, err := s.gs.UpsertNodeForTenant(s.tenant, []string{LabelHost},
		map[string]storage.Value{"key": storage.StringValue(Key(LabelHost, name)), "name": storage.StringValue(name)},
		LabelHost, "key")
	if err != nil {
		t.Fatalf("put host: %v", err)
	}
}

func hostCount(t *testing.T, s *Store, tenant string) int {
	t.Helper()
	nodes, err := s.gs.GetNodesByLabelForTenant(tenant, LabelHost)
	if err != nil {
		t.Fatalf("read hosts: %v", err)
	}
	return len(nodes)
}

func mustOpen(t *testing.T, dir string, key [32]byte, tenant string) *Store {
	t.Helper()
	s, err := Open(dir, key, tenant)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return s
}

func mustClose(t *testing.T, s *Store) {
	t.Helper()
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestOpen_RoundTrip(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "s")
	s := mustOpen(t, dir, testKey(1), "cust-a")
	putHost(t, s, "h1")
	mustClose(t, s)

	s = mustOpen(t, dir, testKey(1), "cust-a")
	defer mustClose(t, s)
	if n := hostCount(t, s, "cust-a"); n != 1 {
		t.Fatalf("hosts after reopen = %d, want 1", n)
	}
}

func TestOpen_RefusesBadArguments(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "s")
	if _, err := Open(dir, testKey(1), ""); err == nil {
		t.Error("empty tenant accepted")
	}
	if _, err := Open(dir, [32]byte{}, "cust-a"); err == nil {
		t.Error("all-zero key accepted")
	}
	// A refused open must leave no lock behind.
	if _, err := os.Stat(dir + ".lock"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("lock left after refused open: %v", err)
	}
	if _, err := OpenEphemeral(dir, ""); err == nil {
		t.Error("ephemeral: empty tenant accepted")
	}
}

func TestOpen_SecondOpenRefused(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "s")
	s := mustOpen(t, dir, testKey(1), "cust-a")
	_, err := Open(dir, testKey(1), "cust-a")
	if !errors.Is(err, actionlog.ErrLocked) {
		t.Fatalf("second Open error = %v, want ErrLocked", err)
	}
	mustClose(t, s)
	mustClose(t, mustOpen(t, dir, testKey(1), "cust-a"))
}

func TestOpen_WrongKeyRefused(t *testing.T) {
	cases := []struct {
		name  string
		write bool
	}{
		{"with data and snapshot", true},
		{"opened and closed with no data", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "s")
			s := mustOpen(t, dir, testKey(1), "cust-a")
			if tc.write {
				putHost(t, s, "h1")
			}
			mustClose(t, s)

			s2, err := Open(dir, testKey(2), "cust-a")
			if err == nil {
				mustClose(t, s2)
				t.Fatal("wrong key accepted")
			}
			// graphdb refuses by its own key check, so no Meta key-check node is needed.
			if !errors.Is(err, storage.ErrEncryptionKeyMismatch) {
				t.Fatalf("error = %v, want ErrEncryptionKeyMismatch", err)
			}
			// The refusal must release the lock and must not harm the data.
			s = mustOpen(t, dir, testKey(1), "cust-a")
			defer mustClose(t, s)
			if tc.write && hostCount(t, s, "cust-a") != 1 {
				t.Fatal("data lost after a refused wrong-key open")
			}
		})
	}
}

func TestOpen_TenantIsCustomerID(t *testing.T) {
	s := mustOpen(t, filepath.Join(t.TempDir(), "s"), testKey(1), "cust-a")
	defer mustClose(t, s)
	putHost(t, s, "h1")
	if n := hostCount(t, s, "cust-a"); n != 1 {
		t.Fatalf("tenant A sees %d hosts, want 1", n)
	}
	if n := hostCount(t, s, "cust-b"); n != 0 {
		t.Fatalf("tenant B sees %d hosts, want 0", n)
	}
}

func TestOpen_SameKeyUnderTwoTenantsMakesTwoNodes(t *testing.T) {
	s := mustOpen(t, filepath.Join(t.TempDir(), "s"), testKey(1), "cust-a")
	defer mustClose(t, s)
	for _, tenant := range []string{"cust-a", "cust-b"} {
		_, created, err := s.gs.UpsertNodeForTenant(tenant, []string{LabelHost},
			map[string]storage.Value{"key": storage.StringValue(Key(LabelHost, "h1"))}, LabelHost, "key")
		if err != nil || !created {
			t.Fatalf("upsert under %s: created=%v err=%v", tenant, created, err)
		}
	}
	if hostCount(t, s, "cust-a") != 1 || hostCount(t, s, "cust-b") != 1 {
		t.Fatal("want one node for each tenant")
	}
}

func TestOpen_TwoCyclesInOneProcess(t *testing.T) {
	for i := range 2 {
		s := mustOpen(t, filepath.Join(t.TempDir(), "s"), testKey(1), "cust-a")
		putHost(t, s, "h")
		mustClose(t, s)
		e, err := OpenEphemeral(filepath.Join(t.TempDir(), "e"), "cust-a")
		if err != nil {
			t.Fatalf("cycle %d: OpenEphemeral: %v", i, err)
		}
		mustClose(t, e)
	}
}

func TestOpen_TwoStoresAtOnce(t *testing.T) {
	a := mustOpen(t, filepath.Join(t.TempDir(), "a"), testKey(1), "cust-a")
	b := mustOpen(t, filepath.Join(t.TempDir(), "b"), testKey(2), "cust-b")
	putHost(t, a, "ha")
	putHost(t, b, "hb1")
	putHost(t, b, "hb2")
	if hostCount(t, a, "cust-a") != 1 || hostCount(t, b, "cust-b") != 2 {
		t.Fatal("stores do not hold their own data")
	}
	if hostCount(t, a, "cust-b") != 0 {
		t.Fatal("store A holds data for tenant B")
	}
	mustClose(t, a)
	mustClose(t, b)
}

func TestOpenEphemeral_WritesNothingDurable(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "e")
	s, err := OpenEphemeral(dir, "cust-a")
	if err != nil {
		t.Fatalf("OpenEphemeral: %v", err)
	}
	putHost(t, s, "h1")
	if hostCount(t, s, "cust-a") != 1 {
		t.Fatal("ephemeral store lost a write")
	}
	mustClose(t, s)
	for _, f := range filesUnder(t, dir) {
		if filepath.Base(f) == "snapshot.json" || filepath.Base(f) == "wal" {
			t.Errorf("ephemeral store left %s", f)
		}
	}
}

func filesUnder(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			out = append(out, p)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	return out
}

// needleForms returns the needle as raw bytes and as base64 at each of the
// three alignments. graphdb's JSON snapshot stores a string value as base64,
// so a raw-bytes search alone would pass on an unencrypted store.
func needleForms(needle string) [][]byte {
	forms := [][]byte{[]byte(needle)}
	for pad := range 3 {
		enc := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", pad) + needle))
		// Drop the characters that the neighbouring bytes change.
		// A short needle has no stable middle, and an empty form would match every file.
		if len(enc) > 8 {
			forms = append(forms, []byte(enc[4:len(enc)-4]))
		}
	}
	return forms
}

func filesContaining(t *testing.T, root, needle string) (hits, all []string) {
	t.Helper()
	all = filesUnder(t, root)
	for _, f := range all {
		b, err := os.ReadFile(f) //nolint:gosec // G304: the path comes from walking a test folder.
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		for _, v := range needleForms(needle) {
			if bytes.Contains(b, v) {
				hits = append(hits, f)
				break
			}
		}
	}
	return hits, all
}

func parentNames(t *testing.T, parent string) []string {
	t.Helper()
	ents, err := os.ReadDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	slices.Sort(names)
	return names
}

func TestStore_NoPlaintextOnDisk(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "s")
	if got := parentNames(t, parent); len(got) != 0 {
		t.Fatalf("parent not empty before open: %v", got)
	}
	s := mustOpen(t, dir, testKey(1), "cust-a")
	putHost(t, s, marker)
	// While open: only the store and its lock may exist beside each other.
	if got := parentNames(t, parent); !slices.Equal(got, []string{"s", "s.lock"}) {
		t.Fatalf("parent while open = %v", got)
	}
	mustClose(t, s)
	if got := parentNames(t, parent); !slices.Equal(got, []string{"s"}) {
		t.Fatalf("parent after close = %v, want only the store", got)
	}

	var all []string
	for _, str := range secretStrings {
		var hits []string
		hits, all = filesContaining(t, parent, str)
		if len(hits) > 0 {
			t.Errorf("plaintext %q found in %v", str, hits)
		}
	}
	// Positive control inside this test: the walk must see real data files.
	var sawWAL, sawSnapshot bool
	for _, f := range all {
		sawWAL = sawWAL || strings.Contains(f, "wal")
		sawSnapshot = sawSnapshot || strings.Contains(f, "snapshot")
	}
	if !sawWAL && !sawSnapshot {
		t.Fatalf("walk saw no WAL or snapshot, files: %v", all)
	}
}

func TestStore_PlaintextVisibleWithoutEncryption(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "s")
	gs, err := storage.NewGraphStorageWithConfig(storage.StorageConfig{DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = gs.UpsertNodeForTenant("cust-a", []string{LabelHost},
		map[string]storage.Value{"key": storage.StringValue(Key(LabelHost, marker)), "name": storage.StringValue(marker)},
		LabelHost, "key")
	if err != nil {
		t.Fatal(err)
	}
	if err := gs.Close(); err != nil {
		t.Fatal(err)
	}
	for _, str := range secretStrings {
		if hits, _ := filesContaining(t, dir, str); len(hits) == 0 {
			t.Errorf("control failed: %q not visible in an unencrypted store", str)
		}
	}
}

func TestClose_ReturnsBothErrors(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "s")
	s := mustOpen(t, dir, testKey(1), "cust-a")
	// Make unlock fail by removing the lock file under the store.
	if err := os.Remove(dir + ".lock"); err != nil {
		t.Fatal(err)
	}
	if err := s.gs.Close(); err != nil {
		t.Fatal(err)
	}
	// The store is already closed, so Close fails twice.
	err := s.Close()
	if err == nil {
		t.Fatal("Close returned nil")
	}
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("unlock error missing from %v", err)
	}
	if !strings.Contains(err.Error(), "already closed") {
		t.Errorf("storage error missing from %v", err)
	}
}
