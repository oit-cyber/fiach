package graph

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/oit-cyber/fiach/internal/oserr"
)

// ErrWrongTenant means the store folder does not belong to this tenant and
// key: the marker differs, or the folder holds graph files and no marker. The
// error carries no tenant bytes.
var ErrWrongTenant = errors.New("graph: the store folder belongs to another customer or key, or has no tenant marker")

// tenantMarkerName is the file in the store folder that binds it to one
// tenant and one key. Its line is the lowercase hex of
// HMAC-SHA256(key = store key, message = tenantMarkerContext 0x1f tenant): the
// HMAC keeps the customer ID off the disk in plain text and binds the key.
const (
	tenantMarkerName    = "fiach-store.v1"
	tenantMarkerContext = "fiach.store.tenant.v1"
	tenantMarkerLen     = 2*sha256.Size + 1 // hex and one newline
)

func tenantMarkerLine(key [32]byte, tenant string) []byte {
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte(tenantMarkerContext + "\x1f" + tenant))
	return append([]byte(hex.EncodeToString(mac.Sum(nil))), '\n')
}

// checkTenantMarker binds dir to the tenant. A new folder gets the marker
// (O_EXCL, mode 0600, synced). A folder with the right marker passes. A folder
// with another marker, or with files and no marker, is ErrWrongTenant, and a
// malformed marker is refused. The caller holds the Fiach lock. This function
// never writes to a folder that already holds files.
func checkTenantMarker(dir string, key [32]byte, tenant string) error {
	want := tenantMarkerLine(key, tenant)
	path := filepath.Join(dir, tenantMarkerName)

	got, err := readTenantMarker(path)
	switch {
	case err == nil:
		return compareTenantMarker(got, want)
	case !errors.Is(err, os.ErrNotExist):
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("graph: create store folder %q: %w", dir, oserr.Inner(err))
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("graph: read store folder %q: %w", dir, oserr.Inner(err))
	}
	if len(entries) > 0 {
		return ErrWrongTenant
	}
	return writeTenantMarker(path, want)
}

// readTenantMarker returns the marker bytes, at most one byte more than a
// valid marker so that extra bytes show.
func readTenantMarker(path string) (b []byte, err error) {
	f, err := os.Open(path) //nolint:gosec // G304: the operator names the store folder.
	if err != nil {
		return nil, fmt.Errorf("graph: read tenant marker %q: %w", path, oserr.Inner(err))
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("graph: read tenant marker %q: %w", path, oserr.Inner(err))
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("graph: the tenant marker is not a regular file")
	}
	b, err = io.ReadAll(io.LimitReader(f, tenantMarkerLen+1))
	if err != nil {
		return nil, fmt.Errorf("graph: read tenant marker %q: %w", path, oserr.Inner(err))
	}
	return b, nil
}

func compareTenantMarker(got, want []byte) error {
	if !wellFormedMarker(got) {
		return errors.New("graph: the tenant marker is malformed: it must be 64 lowercase hex characters and a newline")
	}
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return ErrWrongTenant
	}
	return nil
}

func wellFormedMarker(b []byte) bool {
	if len(b) != tenantMarkerLen || b[len(b)-1] != '\n' {
		return false
	}
	for _, c := range b[:len(b)-1] {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func writeTenantMarker(path string, line []byte) (err error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: the operator names the store folder.
	if err != nil {
		return fmt.Errorf("graph: create tenant marker %q: %w", path, oserr.Inner(err))
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	if _, err := f.Write(line); err != nil {
		return fmt.Errorf("graph: write tenant marker %q: %w", path, oserr.Inner(err))
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("graph: sync tenant marker %q: %w", path, oserr.Inner(err))
	}
	return nil
}
