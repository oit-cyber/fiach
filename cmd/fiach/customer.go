package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/oit-cyber/fiach/internal/trust"
)

// runCustomer dispatches the customer subcommands.
func runCustomer(args []string, stdout, stderr io.Writer, now func() time.Time) (int, error) {
	if len(args) == 0 || args[0] != "make" {
		return exitUsage, fmt.Errorf("%w: the subcommand is make", errUsage)
	}
	return runCustomerMake(args[1:], stdout, stderr, now)
}

// parseKeyHex decodes a 64-character lowercase hex public key. The error
// names the rule and never carries the input.
func parseKeyHex(s, flagName string) (ed25519.PublicKey, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize || hex.EncodeToString(b) != s {
		return nil, fmt.Errorf("%s is not 64 lowercase hex characters", flagName)
	}
	return b, nil
}

// runCustomerMake writes the unsigned customer record. The release holder
// signs it later with ssh-keygen, so this command never holds a signing key.
func runCustomerMake(args []string, stdout, stderr io.Writer, now func() time.Time) (int, error) {
	fs := flag.NewFlagSet("fiach customer make", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var id, name, keyHex, out string
	fs.StringVar(&id, "id", "", "customer ID: 1 to 64 of a-z, 0-9 and hyphen")
	fs.StringVar(&name, "name", "", "customer name: printable ASCII, 1 to 128 bytes")
	fs.StringVar(&keyHex, "custodian-key", "", "custodian public key, 64 lowercase hex")
	fs.StringVar(&out, "out", "", "record file to create")
	if err := fs.Parse(args); err != nil {
		return exitUsage, fmt.Errorf("%w: %w", errUsage, err)
	}
	switch {
	case fs.NArg() != 0:
		return exitUsage, fmt.Errorf("%w: unexpected argument", errUsage)
	case id == "" || name == "" || keyHex == "" || out == "":
		return exitUsage, fmt.Errorf("%w: -id, -name, -custodian-key and -out are required", errUsage)
	}
	pub, err := parseKeyHex(keyHex, "-custodian-key")
	if err != nil {
		return exitError, err
	}
	raw, err := trust.MakeRecord(id, name, pub, now())
	if err != nil {
		return exitError, err
	}
	if err := writeNew(out, raw); err != nil {
		return exitError, err
	}
	if _, err := fmt.Fprintf(stdout, "Wrote the unsigned customer record %q for %q. Sign it with ssh-keygen -Y sign -n %s.\n", out, id, trust.RecordNamespace); err != nil {
		return exitError, fmt.Errorf("write result: %w", err)
	}
	return exitClean, nil
}
