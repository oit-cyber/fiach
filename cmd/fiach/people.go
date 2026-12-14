package main

import (
	"bytes"
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/oit-cyber/fiach/internal/actionlog"
	"github.com/oit-cyber/fiach/internal/approval"
	"github.com/oit-cyber/fiach/internal/oserr"
	"github.com/oit-cyber/fiach/internal/trust"
)

// runPeople dispatches the people subcommands.
func runPeople(args []string, stdout, stderr io.Writer, now func() time.Time) (int, error) {
	if len(args) == 0 {
		return exitUsage, fmt.Errorf("%w: the subcommand is init, add or sign", errUsage)
	}
	switch args[0] {
	case "init":
		return runPeopleInit(args[1:], stdout, stderr)
	case "add":
		return runPeopleAdd(args[1:], stdout, stderr)
	case "sign":
		return runPeopleSign(args[1:], stdout, stderr, now)
	}
	return exitUsage, fmt.Errorf("%w: the subcommand is init, add or sign", errUsage)
}

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

// runPeopleInit writes the three header lines of a new people list. It first
// checks the customer record, so a list is never started for a record that
// the release key did not sign.
func runPeopleInit(args []string, stdout, stderr io.Writer) (int, error) {
	fs := newFlagSet("fiach people init", stderr)
	var customer, logKey, out string
	fs.StringVar(&customer, "customer", "", "customer record R (R.sig must sit next to it)")
	fs.StringVar(&logKey, "log-key", "", "action log public key, 64 lowercase hex")
	fs.StringVar(&out, "out", "", "people list file to create")
	if err := fs.Parse(args); err != nil {
		return exitUsage, fmt.Errorf("%w: %w", errUsage, err)
	}
	switch {
	case fs.NArg() != 0:
		return exitUsage, fmt.Errorf("%w: unexpected argument", errUsage)
	case customer == "" || logKey == "" || out == "":
		return exitUsage, fmt.Errorf("%w: -customer, -log-key and -out are required", errUsage)
	}
	rec, _, err := loadRecord(customer)
	if err != nil {
		return exitError, err
	}
	if _, err := parseKeyHex(logKey, "-log-key"); err != nil {
		return exitError, err
	}
	list := "format,fiach.people.v1\nlog_key," + logKey + "\nkey_id,person,roles,public_key_hex\n"
	if err := writeNew(out, []byte(list)); err != nil {
		return exitError, err
	}
	return exitClean, sayTo(stdout, "Started the people list %q for customer %q.\n", out, rec.CustomerID)
}

func sayTo(w io.Writer, format string, a ...any) error {
	if _, err := fmt.Fprintf(w, format, a...); err != nil {
		return fmt.Errorf("write result: %w", err)
	}
	return nil
}

// runPeopleAdd appends one row. The new list is built in a temporary file in
// the same folder, checked with LoadPeople, and renamed over the old one, so
// a refusal leaves the old list byte for byte.
func runPeopleAdd(args []string, stdout, stderr io.Writer) (int, error) {
	fs := newFlagSet("fiach people add", stderr)
	var list, keyID, person, roles, pubHex string
	fs.StringVar(&list, "people", "", "people list L")
	fs.StringVar(&keyID, "key-id", "", "key ID of the person's key")
	fs.StringVar(&person, "person", "", "person name")
	fs.StringVar(&roles, "roles", "", "operator, approver or operator+approver")
	fs.StringVar(&pubHex, "public-key", "", "person's public key, 64 lowercase hex")
	if err := fs.Parse(args); err != nil {
		return exitUsage, fmt.Errorf("%w: %w", errUsage, err)
	}
	switch {
	case fs.NArg() != 0:
		return exitUsage, fmt.Errorf("%w: unexpected argument", errUsage)
	case list == "" || keyID == "" || person == "" || roles == "" || pubHex == "":
		return exitUsage, fmt.Errorf("%w: -people, -key-id, -person, -roles and -public-key are required", errUsage)
	}
	// Refuse before any write: a signed list must not change.
	if _, err := os.Lstat(list + ".sig"); err == nil {
		return exitError, fmt.Errorf("%q exists: a signed people list must not change", list+".sig")
	} else if !errors.Is(err, os.ErrNotExist) {
		return exitError, fmt.Errorf("check people list signature %q: %w", list+".sig", oserr.Inner(err))
	}
	old, err := readLimited(list, approval.MaxPeopleBytes, "people list")
	if err != nil {
		return exitError, err
	}
	var row bytes.Buffer
	w := csv.NewWriter(&row) // quotes a name that holds a comma or a quote
	if err := errors.Join(w.Write([]string{keyID, person, roles, pubHex}), flushed(w)); err != nil {
		return exitError, fmt.Errorf("build people line: %w", err)
	}
	next := append([]byte(nil), old...)
	if len(next) > 0 && next[len(next)-1] != '\n' {
		next = append(next, '\n')
	}
	next = append(next, row.Bytes()...)
	if err := replaceChecked(list, next); err != nil {
		return exitError, err
	}
	return exitClean, sayTo(stdout, "Added %q to the people list %q.\n", person, list)
}

// replaceChecked writes body to a temporary file next to path, checks it with
// LoadPeople and renames it over path. On any failure it removes the
// temporary file and leaves path as it was.
func replaceChecked(path string, body []byte) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".people-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary file in %q: %w", filepath.Dir(path), oserr.Inner(err))
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, removedTmp(path, os.Remove(tmp.Name())))
		}
	}()
	if _, err := tmp.Write(body); err != nil {
		return errors.Join(fmt.Errorf("write temporary file for %q: %w", path, oserr.Inner(err)), oserr.Inner(tmp.Close()))
	}
	if err := tmp.Sync(); err != nil {
		return errors.Join(fmt.Errorf("sync temporary file for %q: %w", path, oserr.Inner(err)), oserr.Inner(tmp.Close()))
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temporary file for %q: %w", path, oserr.Inner(err))
	}
	if _, err := approval.LoadPeople(bytes.NewReader(body)); err != nil {
		return fmt.Errorf("the people list loader refuses the new list: %w", err)
	}
	// The signature may have appeared since the first check.
	if _, serr := os.Lstat(path + ".sig"); serr == nil {
		return fmt.Errorf("%q exists: a signed people list must not change", path+".sig")
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("replace people list %q: %w", path, oserr.Inner(err))
	}
	return nil
}

// removedTmp names the people list that the failed write was for, and drops
// the raw path of the temporary file from the removal error.
func removedTmp(path string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("remove the temporary file for %q: %w", path, oserr.Inner(err))
}

// runPeopleSign signs the people list with the custodian key and writes L.sig.
func runPeopleSign(args []string, stdout, stderr io.Writer, now func() time.Time) (int, error) {
	fs := newFlagSet("fiach people sign", stderr)
	var list, customer, keyFile string
	fs.StringVar(&list, "people", "", "people list L")
	fs.StringVar(&customer, "customer", "", "customer record R (R.sig must sit next to it)")
	fs.StringVar(&keyFile, "key", "", "custodian key file K")
	if err := fs.Parse(args); err != nil {
		return exitUsage, fmt.Errorf("%w: %w", errUsage, err)
	}
	switch {
	case fs.NArg() != 0:
		return exitUsage, fmt.Errorf("%w: unexpected argument", errUsage)
	case list == "" || customer == "" || keyFile == "":
		return exitUsage, fmt.Errorf("%w: -people, -customer and -key are required", errUsage)
	}
	key, err := builtinKey()
	if err != nil {
		return exitError, err
	}
	recRaw, recSig, err := readRecordFiles(customer)
	if err != nil {
		return exitError, err
	}
	rec, _, err := trust.LoadRecord(recRaw, recSig, key)
	if err != nil {
		return exitError, err
	}
	people, err := readLimited(list, approval.MaxPeopleBytes, "people list")
	if err != nil {
		return exitError, err
	}
	custodian, err := actionlog.LoadKey(keyFile)
	if err != nil {
		return exitError, err
	}
	sig, err := trust.SignPeople(people, rec, custodian, now())
	if err != nil {
		return exitError, err
	}
	// Check the whole chain on the bytes about to be written.
	if _, err := trust.Load(people, sig, recRaw, recSig, key); err != nil {
		return exitError, err
	}
	if err := writeNew(list+".sig", sig); err != nil {
		return exitError, err
	}
	return exitClean, sayTo(stdout, "Signed the people list %q for customer %q.\n", list, rec.CustomerID)
}
