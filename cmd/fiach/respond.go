package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/oit-cyber/fiach/internal/actionlog"
	"github.com/oit-cyber/fiach/internal/approval"
	"github.com/oit-cyber/fiach/internal/plan"
	"github.com/oit-cyber/fiach/internal/respond"
)

// respondSink is the sink of respond. It is a variable so that a test can
// stand in a failing sink. The shipped build always uses the dry-run sink.
var respondSink respond.Sink = respond.DryRunSink{}

type respondFlags struct {
	plan, approval, people, customer, inventory, actionLog, logKey string
	// checkpoint is the log head from the change ticket.
	checkpoint actionlog.Head
}

func parseRespondFlags(args []string, stderr io.Writer) (respondFlags, error) {
	var f respondFlags
	fs := flag.NewFlagSet("fiach respond", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&f.plan, "plan", "", "plan file")
	fs.StringVar(&f.approval, "approval", "", "approval token file")
	fs.StringVar(&f.people, "people", "", "people list")
	fs.StringVar(&f.customer, "customer", "", "customer record (its .sig file sits beside it)")
	fs.StringVar(&f.inventory, "inventory", "", "inventory CSV (version 2)")
	fs.StringVar(&f.actionLog, "actionlog", "", "action log file")
	fs.StringVar(&f.logKey, "logkey", "", "action log key file")
	var head string
	fs.StringVar(&head, "head", "", "log head N:HASH from the change ticket; the log must hold it")
	if err := fs.Parse(args); err != nil {
		return f, fmt.Errorf("%w: %w", errUsage, err)
	}
	switch {
	case fs.NArg() != 0:
		return f, fmt.Errorf("%w: unexpected argument", errUsage)
	case f.plan == "" || f.approval == "" || f.people == "" || f.customer == "" || f.inventory == "" || f.actionLog == "" || f.logKey == "" || head == "":
		return f, fmt.Errorf("%w: -plan, -approval, -people, -customer, -inventory, -actionlog, -logkey and -head are required", errUsage)
	}
	cp, err := parseHead(head)
	if err != nil {
		return f, err
	}
	f.checkpoint = cp
	return f, nil
}

// runRespond checks the plan and the token, then runs the approved item
// through the dry-run sink. Nothing reaches any host: the sink only repeats
// the diff that the approver read.
func runRespond(args []string, stdout, stderr io.Writer, now func() time.Time) (int, error) {
	f, err := parseRespondFlags(args, stderr)
	if err != nil {
		return exitUsage, err
	}
	// The trust chain comes first, before the log key or any file is read.
	chain, err := loadChain(f.people, f.customer)
	if err != nil {
		return exitError, err
	}
	logKey, err := actionlog.LoadKey(f.logKey)
	if err != nil {
		return exitError, err
	}
	rawPlan, err := readLimited(f.plan, plan.MaxPlanBytes, "plan")
	if err != nil {
		return exitError, err
	}
	rawToken, err := readLimited(f.approval, approval.MaxTokenBytes, "approval token")
	if err != nil {
		return exitError, err
	}
	invBytes, err := readInventory(f.inventory)
	if err != nil {
		return exitError, err
	}
	inv, err := parseInventory(invBytes, "respond", stderr)
	if err != nil {
		return exitError, err
	}

	out, err := respond.Execute(context.Background(), respond.Config{
		Plan: rawPlan, Token: rawToken, People: chain.People, Inventory: inv,
		CustomerID: chain.Customer.CustomerID, CustomerSHA256: chain.RecordSHA256,
		LogPath: f.actionLog, Checkpoint: f.checkpoint, LogKey: logKey, Sink: respondSink, Now: func() time.Time { return now().UTC() },
	})
	if err != nil {
		// A failed run may have changed the log. Print the checked hashes and
		// the head, so the operator can find the intent entry and record it.
		// Execute sets RequestID only after it writes that entry.
		if out.RequestID != "" {
			err = errors.Join(err, writeCheckedHashes(stdout, chain.People.SHA256(), inv.SHA256(), out.RequestID))
		}
		if errors.Is(err, respond.ErrSinkFailed) && out.Delivery == respond.DeliveryUnknown {
			err = errors.Join(err, writef(stdout, "The action may have reached the host: check the host before any retry.\n"))
		}
		if out.Head.Seq != 0 {
			err = errors.Join(err, printHead(stdout, out.Head))
		}
		return exitError, err
	}
	// The same three lines that approve prints, so that the operator sees
	// the checked hashes before anything is shown for the sink.
	if err := writeCheckedHashes(stdout, chain.People.SHA256(), inv.SHA256(), out.RequestID); err != nil {
		return exitError, err
	}
	for _, line := range out.Lines {
		if err := writef(stdout, "%s\n", line); err != nil {
			return exitError, err
		}
	}
	return finishRespond(stdout, out)
}

// finishRespond prints the delivery line and the log head of a run that the
// sink did not fail. A delivery state that is not valid after success is a
// fault, but the log has changed by then, so the head is still printed.
func finishRespond(stdout io.Writer, out respond.Outcome) (int, error) {
	switch out.Delivery {
	case respond.DeliverySent:
		// A sent action needs no extra line: the request, the sink lines and
		// the log head already say what ran.
	case respond.DeliveryNotSent:
		if err := writef(stdout, "Dry run: nothing was sent to any host.\n"); err != nil {
			return exitError, err
		}
	default:
		err := fmt.Errorf("respond: delivery state %q is not valid after success", out.Delivery)
		return exitError, errors.Join(err, printHead(stdout, out.Head))
	}
	return exitClean, printHead(stdout, out.Head)
}
