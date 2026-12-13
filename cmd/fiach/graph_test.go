package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var storeKeyRE = regexp.MustCompile(`^[0-9a-f]{64}\n$`)

func TestKeygenStore_RefusesExisting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.key")
	code, stdout, stderr := runCLI([]string{"keygen", "-store", path})
	if code != exitClean {
		t.Fatalf("exit %d, %s", code, stderr)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want nothing: the key is a secret", stdout)
	}
	key := readFile(t, path)
	if !storeKeyRE.Match(key) {
		t.Fatalf("key file is not 64 lowercase hex characters and a newline: %q", key)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode: %v, %v", fi, err)
	}
	// A second run refuses and leaves the key as it was.
	if code, _, _ := runCLI([]string{"keygen", "-store", path}); code != exitError {
		t.Fatalf("second run: exit %d, want %d", code, exitError)
	}
	if !bytes.Equal(key, readFile(t, path)) {
		t.Fatal("the second run replaced the key")
	}
	// Positive control: a new path works, and the keys differ.
	other := filepath.Join(t.TempDir(), "other.key")
	if code, _, stderr := runCLI([]string{"keygen", "-store", other}); code != exitClean {
		t.Fatalf("control: exit %d, %s", code, stderr)
	}
	if bytes.Equal(key, readFile(t, other)) {
		t.Fatal("two runs gave the same key")
	}
}

func TestKeygenStore_UsageErrors(t *testing.T) {
	k := filepath.Join(t.TempDir(), "k")
	cases := map[string][]string{
		"with out":       {"keygen", "-store", k, "-out", k + "2"},
		"with log":       {"keygen", "-store", k, "-log"},
		"with custodian": {"keygen", "-store", k, "-custodian"},
		"with person":    {"keygen", "-store", k, "-person", "A", "-roles", "operator"},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			code, _, stderr := runCLI(args)
			if code != exitUsage || !strings.Contains(stderr, "-store") {
				t.Fatalf("exit %d, stderr %q", code, stderr)
			}
			if _, err := os.Lstat(k); err == nil {
				t.Fatal("a usage error wrote a key")
			}
		})
	}
}
