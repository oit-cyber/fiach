#!/usr/bin/env bash
# Tests of scripts/test.sh, the make test recipe, with a fake "go" that prints
# a set go test -json run and exits with a set status. The real skipgate
# reads that run, so these tests prove how the recipe joins the two results.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
T="$(mktemp -d)"
trap 'rm -rf -- "$T"' EXIT
fails=0
fail() { echo "FAIL: $*" >&2; fails=$((fails + 1)); }
pass() { echo "ok: $*"; }

(cd "$ROOT" && go build -o "$T/skipgate" ./tools/skipgate)
printf 'internal/graph\tTestS\truns as a child only\n' >"$T/skips.tsv"
printf 'internal/graph\tTestR\tproves a rule\n' >"$T/required.tsv"

# The fake go prints $T/auto.json for the fiach_auto run and $T/default.json
# for the other run, then exits with the status in the matching .rc file.
cat >"$T/go" <<'EOF'
#!/usr/bin/env bash
run=default
case " $* " in *" fiach_auto "*) run=auto ;; esac
cat "$FAKE_DIR/$run.json"
exit "$(cat "$FAKE_DIR/$run.rc")"
EOF
chmod +x "$T/go"

ev() { # action test
	printf '{"Action":"%s","Package":"github.com/oit-cyber/fiach/internal/graph","Test":"%s"}\n' "$1" "$2"
}
clean="$(ev pass TestR)
$(ev skip TestS)"

# case NAME WANT DEFAULT_JSON DEFAULT_RC AUTO_JSON AUTO_RC: WANT is pass or fail.
case_() {
	local name=$1 want=$2
	printf '%s\n' "$3" >"$T/default.json"
	echo "$4" >"$T/default.rc"
	printf '%s\n' "$5" >"$T/auto.json"
	echo "$6" >"$T/auto.rc"
	local got=pass
	if ! GO="$T/go" FAKE_DIR="$T" SKIPGATE="$T/skipgate" \
		SKIPGATE_SKIPS="$T/skips.tsv" SKIPGATE_REQUIRED="$T/required.tsv" \
		bash "$ROOT/scripts/test.sh" >"$T/out" 2>&1; then
		got=fail
	fi
	if [[ $got == "$want" ]]; then
		pass "$name"
	else
		fail "$name: make test recipe gave $got, want $want"
		sed 's/^/    /' "$T/out" >&2
	fi
}

# Positive control: a clean run passes, so a fail below is the rule's doing.
case_ "clean runs pass" pass "$clean" 0 "$clean" 0
case_ "an unlisted skip fails while go test exits 0" fail "$clean
$(ev skip TestNew)" 0 "$clean" 0
case_ "go test exit 1 fails while the gate is clean" fail "$clean" 0 "$clean" 1
case_ "a required test absent from the fiach_auto run only fails" fail "$clean" 0 "$(ev skip TestS)" 0

if ((fails > 0)); then
	echo "test-gate-test: $fails failed" >&2
	exit 1
fi
echo "test-gate-test: PASS"
