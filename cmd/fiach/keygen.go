package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/oit-cyber/fiach/internal/approval"
	"github.com/oit-cyber/fiach/internal/envelope"
)

// validRoles are the role lists that LoadPeople accepts.
var validRoles = map[string]bool{"operator": true, "approver": true, "operator+approver": true}

// runKeygen writes a new Ed25519 seed to -out and prints the line that goes
// in the people list: a person row, or the log_key line with -log. With
// -custodian it prints the custodian_key line that the customer record needs.
// With -store it writes a 32-byte graph store key instead and prints nothing.
func runKeygen(args []string, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("fiach keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var out, person, roles, store string
	var isLog, isCustodian bool
	fs.StringVar(&out, "out", "", "key file to create (hex seed, mode 0600)")
	fs.StringVar(&person, "person", "", "person name for the people list")
	fs.StringVar(&store, "store", "", "graph store key file to create (64 hex characters, mode 0600)")
	fs.StringVar(&roles, "roles", "", "operator, approver or operator+approver")
	fs.BoolVar(&isLog, "log", false, "make the action log key and print its log_key line")
	fs.BoolVar(&isCustodian, "custodian", false, "make the custodian key and print its custodian_key line")
	if err := fs.Parse(args); err != nil {
		return exitUsage, fmt.Errorf("%w: %w", errUsage, err)
	}
	switch {
	case fs.NArg() != 0:
		return exitUsage, fmt.Errorf("%w: unexpected argument", errUsage)
	case store != "" && (out != "" || isLog || isCustodian || person != "" || roles != ""):
		return exitUsage, fmt.Errorf("%w: -store does not take -out, -log, -custodian, -person or -roles", errUsage)
	case store != "":
		// Valid: the store key needs no other flag.
	case out == "":
		return exitUsage, fmt.Errorf("%w: -out is required", errUsage)
	case isCustodian && (isLog || person != "" || roles != ""):
		return exitUsage, fmt.Errorf("%w: -custodian does not take -log, -person or -roles", errUsage)
	case isLog && (person != "" || roles != ""):
		return exitUsage, fmt.Errorf("%w: -log does not take -person or -roles", errUsage)
	case !isLog && !isCustodian && (person == "" || roles == ""):
		return exitUsage, fmt.Errorf("%w: -person and -roles are required without -log or -custodian", errUsage)
	case !isLog && !isCustodian && !validRoles[roles]:
		return exitUsage, fmt.Errorf("%w: -roles must be operator, approver or operator+approver", errUsage)
	}

	if store != "" {
		if err := writeStoreKey(store); err != nil {
			return exitError, err
		}
		return exitClean, nil
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return exitError, fmt.Errorf("generate key: %w", err)
	}
	pubHex := hex.EncodeToString(pub)
	var line string
	switch {
	case isLog:
		line = "log_key," + pubHex + "\n"
	case isCustodian:
		line = "custodian_key," + pubHex + "," + envelope.KeyID(pub) + "\n"
	default:
		if line, err = personRow(pub, person, roles); err != nil {
			return exitError, err
		}
	}
	if err := writeNew(out, []byte(hex.EncodeToString(priv.Seed())+"\n")); err != nil {
		return exitError, err
	}
	if _, err := io.WriteString(stdout, line); err != nil {
		return exitError, fmt.Errorf("write people line: %w", err)
	}
	return exitClean, nil
}

// writeStoreKey writes a random 32-byte key as 64 lowercase hex characters and
// a newline, to a new file. It prints nothing: the key is a secret.
func writeStoreKey(path string) error {
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return fmt.Errorf("generate store key: %w", err)
	}
	return writeNew(path, []byte(hex.EncodeToString(key[:])+"\n"))
}

// personRow builds the people-list row and checks that LoadPeople accepts it
// (in a one-row list with a throwaway log key), so a name or role that the
// loader refuses fails before any key file exists.
func personRow(pub ed25519.PublicKey, person, roles string) (string, error) {
	var b strings.Builder
	w := csv.NewWriter(&b) // quotes a name that holds a comma or a quote
	if err := errors.Join(w.Write([]string{envelope.KeyID(pub), person, roles, hex.EncodeToString(pub)}), flushed(w)); err != nil {
		return "", fmt.Errorf("build people line: %w", err)
	}
	logPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", fmt.Errorf("generate key: %w", err)
	}
	list := "format,fiach.people.v1\nlog_key," + hex.EncodeToString(logPub) + "\nkey_id,person,roles,public_key_hex\n" + b.String()
	if _, err := approval.LoadPeople(strings.NewReader(list)); err != nil {
		return "", fmt.Errorf("-person or -roles: the people list loader refuses the row: %w", err)
	}
	return b.String(), nil
}

func flushed(w *csv.Writer) error {
	w.Flush()
	return w.Error()
}
