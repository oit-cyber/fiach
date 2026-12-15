#!/usr/bin/env bash
# The make test recipe. Runs the tests twice (default tags, and fiach_auto)
# and passes each run through tools/skipgate, because go test reports a
# skipped safety test the same as a passed one. Fails when either go test
# fails or the gate finds a violation in either run.
#
# GO, SKIPGATE, SKIPGATE_SKIPS and SKIPGATE_REQUIRED replace the defaults;
# scripts/test-gate-test.sh uses them to run this recipe on a fake go.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GO="${GO:-go}"
SKIPS="${SKIPGATE_SKIPS:-$ROOT/tools/skipgate/skips.tsv}"
REQUIRED="${SKIPGATE_REQUIRED:-$ROOT/tools/skipgate/required.tsv}"
T="$(mktemp -d)"
trap 'rm -rf -- "$T"' EXIT

gate="${SKIPGATE:-}"
if [[ -z $gate ]]; then
	(cd "$ROOT" && "$GO" build -o "$T/skipgate" ./tools/skipgate)
	gate="$T/skipgate"
fi

status=0
# check NAME CMD...: run CMD in the repo root, keep its exit status, and gate
# its output. Both results count, so neither hides the other.
check() {
	local name=$1 rc=0
	shift
	(cd "$ROOT" && "$@") >"$T/$name.json" || rc=$?
	echo "== skipgate ($name run)"
	if ! "$gate" -skips "$SKIPS" -required "$REQUIRED" <"$T/$name.json"; then
		status=1
	fi
	if ((rc != 0)); then
		echo "test: go test ($name run) exited $rc" >&2
		status=1
	fi
}

check default "$GO" test -json -count=1 ./...
check fiach_auto env FIACH_EXPECT_AUTO=1 "$GO" test -json -count=1 -tags fiach_auto ./...
exit "$status"
