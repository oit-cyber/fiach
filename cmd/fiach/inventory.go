package main

import (
	"fmt"
	"io"
	"time"

	"github.com/oit-cyber/fiach/internal/actionlog"
	"github.com/oit-cyber/fiach/internal/asset"
	"github.com/oit-cyber/fiach/internal/trust"
)

// runInventory dispatches the inventory subcommands. Today it has one: sign.
func runInventory(args []string, stdout, stderr io.Writer, now func() time.Time) (int, error) {
	if len(args) == 0 || args[0] != "sign" {
		return exitUsage, fmt.Errorf("%w: the subcommand is sign", errUsage)
	}
	return runInventorySign(args[1:], stdout, stderr, now)
}

// runInventorySign signs the inventory with the custodian key and writes I.sig.
func runInventorySign(args []string, stdout, stderr io.Writer, now func() time.Time) (int, error) {
	fs := newFlagSet("fiach inventory sign", stderr)
	var inv, customer, keyFile string
	fs.StringVar(&inv, "inventory", "", "inventory I")
	fs.StringVar(&customer, "customer", "", "customer record R (R.sig must sit next to it)")
	fs.StringVar(&keyFile, "key", "", "custodian key file K")
	if err := fs.Parse(args); err != nil {
		return exitUsage, fmt.Errorf("%w: %w", errUsage, err)
	}
	switch {
	case fs.NArg() != 0:
		return exitUsage, fmt.Errorf("%w: unexpected argument", errUsage)
	case inv == "" || customer == "" || keyFile == "":
		return exitUsage, fmt.Errorf("%w: -inventory, -customer and -key are required", errUsage)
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
	raw, err := readLimited(inv, asset.MaxInventoryBytes, "inventory")
	if err != nil {
		return exitError, err
	}
	custodian, err := actionlog.LoadKey(keyFile)
	if err != nil {
		return exitError, err
	}
	sig, err := trust.SignInventory(raw, rec, custodian, now())
	if err != nil {
		return exitError, err
	}
	// Check the pair on the bytes about to be written.
	if _, err := trust.LoadInventory(raw, sig, rec); err != nil {
		return exitError, err
	}
	if err := writeNew(inv+".sig", sig); err != nil {
		return exitError, err
	}
	return exitClean, sayTo(stdout, "Signed the inventory %q for customer %q.\n", inv, rec.CustomerID)
}
