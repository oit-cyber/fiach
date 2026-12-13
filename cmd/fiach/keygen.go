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

	"github.com/oit-cyber/fiach/internal/envelope"
)

// validRoles are the role lists that LoadPeople accepts.
var validRoles = map[string]bool{"operator": true, "approver": true, "operator+approver": true}

// runKeygen writes a new Ed25519 seed to -out and prints the line that goes
// in the people list: a person row, or the log_key line with -log.
func runKeygen(args []string, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("fiach keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var out, person, roles string
	var isLog bool
	fs.StringVar(&out, "out", "", "key file to create (hex seed, mode 0600)")
	fs.StringVar(&person, "person", "", "person name for the people list")
	fs.StringVar(&roles, "roles", "", "operator, approver or operator+approver")
	fs.BoolVar(&isLog, "log", false, "make the action log key and print its log_key line")
	if err := fs.Parse(args); err != nil {
		return exitUsage, fmt.Errorf("%w: %w", errUsage, err)
	}
	switch {
	case fs.NArg() != 0:
		return exitUsage, fmt.Errorf("%w: unexpected argument", errUsage)
	case out == "":
		return exitUsage, fmt.Errorf("%w: -out is required", errUsage)
	case isLog && (person != "" || roles != ""):
		return exitUsage, fmt.Errorf("%w: -log does not take -person or -roles", errUsage)
	case !isLog && (person == "" || roles == ""):
		return exitUsage, fmt.Errorf("%w: -person and -roles are required without -log", errUsage)
	case !isLog && !validRoles[roles]:
		return exitUsage, fmt.Errorf("%w: -roles must be operator, approver or operator+approver", errUsage)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return exitError, fmt.Errorf("generate key: %w", err)
	}
	if err := writeNew(out, []byte(hex.EncodeToString(priv.Seed())+"\n")); err != nil {
		return exitError, err
	}
	pubHex := hex.EncodeToString(pub)
	if isLog {
		_, err = fmt.Fprintf(stdout, "log_key,%s\n", pubHex)
	} else {
		// A csv writer quotes a name that holds a comma or a quote.
		w := csv.NewWriter(stdout)
		err = errors.Join(w.Write([]string{envelope.KeyID(pub), person, roles, pubHex}), flushed(w))
	}
	if err != nil {
		return exitError, fmt.Errorf("write people line: %w", err)
	}
	return exitClean, nil
}

func flushed(w *csv.Writer) error {
	w.Flush()
	return w.Error()
}
