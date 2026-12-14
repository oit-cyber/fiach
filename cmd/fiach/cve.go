package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/oit-cyber/fiach/internal/cve"
	"github.com/oit-cyber/fiach/internal/oserr"
)

// runCVE dispatches the cve subcommands. The one subcommand is build.
func runCVE(args []string, stdout, stderr io.Writer) (int, error) {
	if len(args) == 0 || args[0] != "build" {
		return exitUsage, fmt.Errorf("%w: the subcommand is build", errUsage)
	}
	return runCVEBuild(args[1:], stdout, stderr)
}

// runCVEBuild writes the gzip CVE bundle. It runs no git and no other
// program: release.sh reads the commit and the date and passes them in.
func runCVEBuild(args []string, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("fiach cve build", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var cvelist, out, commit, date string
	fs.StringVar(&cvelist, "cvelist", "", "cvelistV5 checkout")
	fs.StringVar(&out, "out", "", "bundle file to create (never replaced)")
	fs.StringVar(&commit, "commit", "", "cvelistV5 commit, 40 lowercase hex characters")
	fs.StringVar(&date, "date", "", "cvelistV5 commit date, RFC 3339 UTC with a Z suffix")
	if err := fs.Parse(args); err != nil {
		return exitUsage, fmt.Errorf("%w: %w", errUsage, err)
	}
	switch {
	case fs.NArg() != 0:
		return exitUsage, fmt.Errorf("%w: unexpected argument", errUsage)
	case cvelist == "" || out == "" || commit == "" || date == "":
		return exitUsage, fmt.Errorf("%w: -cvelist, -out, -commit and -date are required", errUsage)
	}
	end, err := buildBundleFile(cvelist, out, commit, date)
	if err != nil {
		return exitError, err
	}
	if _, err := fmt.Fprintf(stdout, "CVE bundle: %d records, commit %s, date %s\n", end.Records, end.Commit, end.Date); err != nil {
		return exitError, fmt.Errorf("write summary: %w", err)
	}
	return exitClean, nil
}

// buildBundleFile creates out with O_EXCL and removes it on any error, so a
// partial bundle never stays for a later step to sign. A file that already
// existed is never touched: O_EXCL fails before the removal can apply.
func buildBundleFile(cvelist, out, commit, date string) (end cve.End, err error) {
	f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: the operator's -out path.
	if err != nil {
		return cve.End{}, fmt.Errorf("create bundle file %q: %w", out, oserr.Inner(err))
	}
	defer func() {
		if err == nil {
			return
		}
		err = errors.Join(err, f.Close())
		if rmErr := os.Remove(out); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			err = errors.Join(err, fmt.Errorf("remove partial bundle %q: %w", out, oserr.Inner(rmErr)))
		}
	}()
	bw := bufio.NewWriter(f)
	if end, err = cve.Build(cvelist, commit, date, bw); err != nil {
		return cve.End{}, err
	}
	if err = bw.Flush(); err != nil {
		return cve.End{}, fmt.Errorf("write bundle file %q: %w", out, oserr.Inner(err))
	}
	if err = f.Sync(); err != nil {
		return cve.End{}, fmt.Errorf("sync bundle file %q: %w", out, oserr.Inner(err))
	}
	if err = f.Close(); err != nil {
		return cve.End{}, fmt.Errorf("close bundle file %q: %w", out, oserr.Inner(err))
	}
	return end, nil
}
