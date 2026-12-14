package graph

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// oddName is a folder name that an attacker or a careless operator could
// pick: a newline and a right-to-left override. Neither may reach an error
// text raw, and an error that names a path names it in its %q form.
const oddName = "a\nb\u202ec"

func checkNoRawPath(t *testing.T, site string, err error, target error, quoted string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: no error", site)
	}
	msg := err.Error()
	if strings.Contains(msg, "a\nb") || strings.ContainsRune(msg, '\u202e') {
		t.Errorf("%s: raw path in %q", site, msg)
	}
	if !errors.Is(err, target) {
		t.Errorf("%s: errors.Is(%v) = false for %q", site, target, msg)
	}
	if !strings.Contains(msg, strconv.Quote(quoted)) {
		t.Errorf("%s: %q does not name the path with %%q", site, msg)
	}
}

func skipIfRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root ignores folder permissions")
	}
}

func TestTenantMarkerPathErrorsAreEscaped(t *testing.T) {
	var key [32]byte
	key[0] = 1

	// readTenantMarker open: the marker file is missing.
	missing := filepath.Join(t.TempDir(), oddName, tenantMarkerName)
	_, err := readTenantMarker(missing)
	checkNoRawPath(t, "readTenantMarker open", err, fs.ErrNotExist, missing)

	// checkTenantMarker marker open: the store folder has a regular file as
	// its parent, so the open fails with ENOTDIR and not ErrNotExist.
	file := filepath.Join(t.TempDir(), oddName)
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	err = checkTenantMarker(filepath.Join(file, "store"), key, "t")
	checkNoRawPath(t, "checkTenantMarker marker", err, syscall.ENOTDIR, filepath.Join(file, "store", tenantMarkerName))

	// writeTenantMarker create: the folder does not exist.
	absent := filepath.Join(t.TempDir(), oddName, tenantMarkerName)
	err = writeTenantMarker(absent, tenantMarkerLine(key, "t"))
	checkNoRawPath(t, "writeTenantMarker create", err, fs.ErrNotExist, absent)
}

func TestTenantMarkerPermissionErrorsAreEscaped(t *testing.T) {
	skipIfRoot(t)
	var key [32]byte
	key[0] = 1

	// MkdirAll: the parent allows search but not write, and the store folder
	// does not exist.
	parent := filepath.Join(t.TempDir(), oddName)
	if err := os.Mkdir(parent, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(parent, 0o700); err != nil { //nolint:gosec // G302: a folder needs the search bit so that TempDir can remove it.
			t.Error(err)
		}
	})
	dir := filepath.Join(parent, "store")
	err := checkTenantMarker(dir, key, "t")
	checkNoRawPath(t, "checkTenantMarker mkdir", err, fs.ErrPermission, dir)

	// ReadDir: the folder allows search and write but not read.
	noRead := filepath.Join(t.TempDir(), oddName)
	if err := os.Mkdir(noRead, 0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(noRead, 0o700); err != nil { //nolint:gosec // G302: a folder needs the search bit so that TempDir can remove it.
			t.Error(err)
		}
	})
	err = checkTenantMarker(noRead, key, "t")
	checkNoRawPath(t, "checkTenantMarker readdir", err, fs.ErrPermission, noRead)

	// Positive control: a writable empty folder passes.
	if err := checkTenantMarker(filepath.Join(t.TempDir(), oddName), key, "t"); err != nil {
		t.Fatalf("control: %v", err)
	}
}
