package main

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/oit-cyber/fiach/internal/actionlog"
	"github.com/oit-cyber/fiach/internal/evidence"
	"github.com/oit-cyber/fiach/internal/oserr"
	"github.com/oit-cyber/fiach/internal/trust"
)

// countedKinds is the order in which log verify prints the entry counts.
var countedKinds = []actionlog.Kind{actionlog.KindInit, actionlog.KindProposal, actionlog.KindIntent, actionlog.KindResult}

// printHead prints the head line that plan, respond, log init and log verify
// share. A person copies it to hold as a checkpoint for log verify -head.
func printHead(w io.Writer, h actionlog.Head) error {
	return writef(w, "Log head: %d %s\n", h.Seq, h.Hash)
}

// runLog dispatches the log subcommands.
func runLog(args []string, stdout, stderr io.Writer, now func() time.Time) (int, error) {
	if len(args) > 0 {
		switch args[0] {
		case "init":
			return runLogInit(args[1:], stdout, stderr, now)
		case "verify":
			return runLogVerify(args[1:], stdout, stderr)
		}
	}
	return exitUsage, fmt.Errorf("%w: the subcommand is init or verify", errUsage)
}

// runLogInit starts a log with its init entry. The log lock covers the check
// that the file is absent and the append, so two runs cannot both start a log.
// actionlog.Open creates a missing file, so the absence check must come first.
func runLogInit(args []string, stdout, stderr io.Writer, now func() time.Time) (_ int, err error) {
	fs := newFlagSet("fiach log init", stderr)
	var logPath, keyPath, people, customer string
	fs.StringVar(&logPath, "actionlog", "", "action log file to create")
	fs.StringVar(&keyPath, "logkey", "", "action log key file")
	fs.StringVar(&people, "people", "", "people list")
	fs.StringVar(&customer, "customer", "", "customer record (its .sig file sits beside it)")
	if err := fs.Parse(args); err != nil {
		return exitUsage, fmt.Errorf("%w: %w", errUsage, err)
	}
	switch {
	case fs.NArg() != 0:
		return exitUsage, fmt.Errorf("%w: unexpected argument", errUsage)
	case logPath == "" || keyPath == "" || people == "" || customer == "":
		return exitUsage, fmt.Errorf("%w: -actionlog, -logkey, -people and -customer are required", errUsage)
	}
	chain, err := loadChain(people, customer)
	if err != nil {
		return exitError, err
	}
	key, err := actionlog.LoadKey(keyPath)
	if err != nil {
		return exitError, err
	}
	unlock, err := actionlog.Lock(logPath)
	if err != nil {
		return exitError, err
	}
	defer func() {
		if uerr := unlock(); uerr != nil {
			err = errors.Join(err, fmt.Errorf("remove log lock: %w", uerr))
		}
	}()
	if _, statErr := os.Lstat(logPath); statErr == nil {
		return exitError, fmt.Errorf("%q exists: log init never adds to a log", logPath)
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return exitError, fmt.Errorf("check action log %q: %w", logPath, oserr.Inner(statErr))
	}
	if !bytes.Equal(key[ed25519.SeedSize:], chain.People.LogKey()) {
		return exitError, errors.New("the log key is not the log_key of the people list")
	}
	head, err := appendInit(logPath, key, trust.LogInit{CustomerID: chain.Customer.CustomerID, PeopleSHA256: chain.People.SHA256()}, now().UTC())
	if err != nil {
		return exitError, err
	}
	return exitClean, printHead(stdout, head)
}

func appendInit(path string, key ed25519.PrivateKey, p trust.LogInit, at time.Time) (_ actionlog.Head, err error) {
	l, err := actionlog.Open(path, key)
	if err != nil {
		return actionlog.Head{}, err
	}
	defer func() { err = errors.Join(err, l.Close()) }()
	return l.Append(actionlog.KindInit, at, p)
}

// parseHead reads N:HASH with N at least 1 and HASH 64 lowercase hex. The
// error never carries the text that the operator typed.
func parseHead(s string) (actionlog.Head, error) {
	seq, hash, ok := strings.Cut(s, ":")
	n, err := strconv.ParseUint(seq, 10, 64)
	if !ok || err != nil || n < 1 || !evidence.IsSHA256Hex(hash) {
		return actionlog.Head{}, fmt.Errorf("%w: -head is not N:HASH with N at least 1 and 64 lowercase hex", errUsage)
	}
	return actionlog.Head{Seq: n, Hash: hash}, nil
}

// runLogVerify checks the whole log with the key of the people list, checks
// entry 1 against the customer, and prints the entry counts and the head.
func runLogVerify(args []string, stdout, stderr io.Writer) (int, error) {
	fs := newFlagSet("fiach log verify", stderr)
	var logPath, people, customer, headFlag string
	fs.StringVar(&logPath, "actionlog", "", "action log file")
	fs.StringVar(&people, "people", "", "people list")
	fs.StringVar(&customer, "customer", "", "customer record (its .sig file sits beside it)")
	fs.StringVar(&headFlag, "head", "", "checkpoint N:HASH that the log must hold")
	if err := fs.Parse(args); err != nil {
		return exitUsage, fmt.Errorf("%w: %w", errUsage, err)
	}
	switch {
	case fs.NArg() != 0:
		return exitUsage, fmt.Errorf("%w: unexpected argument", errUsage)
	case logPath == "" || people == "" || customer == "":
		return exitUsage, fmt.Errorf("%w: -actionlog, -people and -customer are required", errUsage)
	}
	// An empty -head is a bad value, not an absent flag.
	var headSet bool
	fs.Visit(func(f *flag.Flag) { headSet = headSet || f.Name == "head" })
	var checkpoint actionlog.Head
	if headSet {
		var err error
		if checkpoint, err = parseHead(headFlag); err != nil {
			return exitUsage, err
		}
	}
	chain, err := loadChain(people, customer)
	if err != nil {
		return exitError, err
	}
	counts, head, err := verifyLog(logPath, chain, checkpoint)
	if err != nil {
		return exitError, err
	}
	for _, k := range countedKinds {
		if err := writef(stdout, "%s %d\n", k, counts[k]); err != nil {
			return exitError, err
		}
	}
	return exitClean, printHead(stdout, head)
}

// verifyLog verifies the log file and checks that entry 1 is a valid init for
// the customer of chain. A missing or empty log is refused. It counts the
// entries of each kind.
func verifyLog(path string, chain trust.Chain, checkpoint actionlog.Head) (_ map[actionlog.Kind]int, _ actionlog.Head, err error) {
	f, err := os.Open(path) //nolint:gosec // G304: the operator names the log.
	if err != nil {
		return nil, actionlog.Head{}, fmt.Errorf("open action log %q: %w", path, oserr.Inner(err))
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	counts := map[actionlog.Kind]int{}
	head, err := actionlog.Verify(f, chain.People.LogKey(), actionlog.VerifyOptions{
		Checkpoint: checkpoint,
		Visit: func(e actionlog.Entry) error {
			if e.Seq == 1 {
				if err := trust.CheckInit(e, chain.Customer.CustomerID); err != nil {
					return err
				}
			}
			counts[e.Kind]++
			return nil
		},
	})
	if err != nil {
		return nil, actionlog.Head{}, fmt.Errorf("action log does not verify: %w", err)
	}
	if head.Seq == 0 {
		return nil, actionlog.Head{}, fmt.Errorf("action log does not verify: %w: the log has no entry", trust.ErrLogInit)
	}
	return counts, head, nil
}
