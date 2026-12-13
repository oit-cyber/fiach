package graph

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/oit-cyber/fiach/internal/actionlog"
)

// snapshot maps each file under dir to its mode and bytes.
func snapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		if d.IsDir() {
			out[rel] = "dir"
			return nil
		}
		b, err := os.ReadFile(p) //nolint:gosec // G304: a path under the test folder.
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		out[rel] = info.Mode().String() + " " + string(b)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func sameSnapshot(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func TestOpen_RefusesAnotherTenantAndLeavesTheFolderUntouched(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "s")
	s := mustOpen(t, dir, testKey(1), "cust-a")
	putHost(t, s, "h1")
	mustClose(t, s)
	before := snapshot(t, dir)

	_, err := Open(dir, testKey(1), "cust-b")
	if !errors.Is(err, ErrWrongTenant) {
		t.Fatalf("Open as another tenant: err = %v, want ErrWrongTenant", err)
	}
	for _, name := range []string{"cust-a", "cust-b"} {
		if strings.Contains(err.Error(), name) {
			t.Errorf("the error carries a tenant name: %q", err)
		}
	}
	if after := snapshot(t, dir); !sameSnapshot(before, after) {
		t.Errorf("the refusal changed the folder:\nbefore %d entries, after %d entries", len(before), len(after))
	}
	// The refusal must release the lock.
	if _, err := os.Lstat(dir + ".lock"); err == nil {
		t.Error("the refusal left the lock file")
	}
	// Positive control: the same tenant opens, so the refusal came from the
	// tenant and the data is still there.
	s = mustOpen(t, dir, testKey(1), "cust-a")
	defer mustClose(t, s)
	if n := hostCount(t, s, "cust-a"); n != 1 {
		t.Fatalf("hosts after the refusal = %d, want 1", n)
	}
}

func TestOpen_MarkerHoldsNoTenantInClear(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "s")
	mustClose(t, mustOpen(t, dir, testKey(1), "cust-a"))
	b, err := os.ReadFile(filepath.Join(dir, tenantMarkerName)) //nolint:gosec // G304: a path under the test folder.
	if err != nil {
		t.Fatal(err)
	}
	k := testKey(1)
	mac := hmac.New(sha256.New, k[:])
	mac.Write([]byte("fiach.store.tenant.v1\x1fcust-a"))
	if want := hex.EncodeToString(mac.Sum(nil)) + "\n"; string(b) != want {
		t.Errorf("marker = %q, want %q", b, want)
	}
	info, err := os.Stat(filepath.Join(dir, tenantMarkerName))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("marker mode = %v, err %v, want 0600", info.Mode().Perm(), err)
	}
}

func TestOpen_RefusesGraphFilesWithNoMarker(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "s")
	mustClose(t, mustOpen(t, dir, testKey(1), "cust-a"))
	if err := os.Remove(filepath.Join(dir, tenantMarkerName)); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, dir)
	_, err := Open(dir, testKey(1), "cust-a")
	if !errors.Is(err, ErrWrongTenant) {
		t.Fatalf("err = %v, want ErrWrongTenant", err)
	}
	if after := snapshot(t, dir); !sameSnapshot(before, after) {
		t.Error("the refusal changed the folder")
	}
	// Positive control: an empty existing folder is a new store.
	empty := filepath.Join(t.TempDir(), "e")
	if err := os.Mkdir(empty, 0o700); err != nil {
		t.Fatal(err)
	}
	mustClose(t, mustOpen(t, empty, testKey(1), "cust-a"))
}

func TestOpen_RefusesAMalformedMarker(t *testing.T) {
	valid := func() string {
		k := testKey(1)
		mac := hmac.New(sha256.New, k[:])
		mac.Write([]byte("fiach.store.tenant.v1\x1fcust-a"))
		return hex.EncodeToString(mac.Sum(nil))
	}()
	cases := map[string]string{
		"empty":         "",
		"no newline":    valid,
		"short":         valid[:63] + "\n",
		"extra line":    valid + "\n" + valid + "\n",
		"extra bytes":   valid + "\nx",
		"not hex":       strings.Repeat("z", 64) + "\n",
		"uppercase":     strings.ToUpper(valid) + "\n",
		"too long":      strings.Repeat("a", 1<<16) + "\n",
		"with CRLF":     valid + "\r\n",
		"leading space": " " + valid[1:] + "\n",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "s")
			mustClose(t, mustOpen(t, dir, testKey(1), "cust-a"))
			if err := os.WriteFile(filepath.Join(dir, tenantMarkerName), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			before := snapshot(t, dir)
			s, err := Open(dir, testKey(1), "cust-a")
			if err == nil {
				mustClose(t, s)
				t.Fatal("a malformed marker was accepted")
			}
			if errors.Is(err, actionlog.ErrLocked) {
				t.Fatalf("err = %v", err)
			}
			if after := snapshot(t, dir); !sameSnapshot(before, after) {
				t.Error("the refusal changed the folder")
			}
		})
	}
	// Positive control: the valid line opens.
	dir := filepath.Join(t.TempDir(), "s")
	mustClose(t, mustOpen(t, dir, testKey(1), "cust-a"))
	if err := os.WriteFile(filepath.Join(dir, tenantMarkerName), []byte(valid+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustClose(t, mustOpen(t, dir, testKey(1), "cust-a"))
}
