#!/usr/bin/env bash
# Tests of scripts/release.sh that need no Velociraptor binary and no network:
# the rules render step and the work folder cleanup.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REL="$ROOT/scripts/release.sh"
# Source the script: it only defines functions. Each call below runs in a
# subshell, so its exit, its traps and its variables stay out of this shell.
# shellcheck source=release.sh
source "$REL"
T="$(mktemp -d)"
trap 'rm -rf -- "$T"' EXIT
fails=0
fail() { echo "FAIL: $*" >&2; fails=$((fails + 1)); }
pass() { echo "ok: $*"; }

# --- render: the Rules block, with its 5-space indent removed, equals the rule file.
rules_block() { # SPEC: print the lines between "Rules: |2" and "Target:" with the indent removed
	sed -n '/^   Rules: |2$/,/^Target:/{//d;p}' "$1" | sed 's/^     //'
}
printf 'rule A\n{\n    condition: true\n}\n' >"$T/normal.yar"
printf '\n    indented\nrule X { condition: true }\n' >"$T/lead.yar"
printf '  \n\t\n' >"$T/white.yar"
: >"$T/zero.yar"

for tmpl in collector-linux.yaml.tmpl collector-windows.yaml.tmpl; do
	for f in normal lead; do
		out="$T/$f-$tmpl"
		if ! (RULES="$T/$f.yar" render_spec "$tmpl" "$out") 2>"$T/err"; then
			fail "render $f $tmpl exited non-zero: $(cat "$T/err")"
			continue
		fi
		if rules_block "$out" | cmp -s - "$T/$f.yar"; then pass "render $f $tmpl equals the rule text"
		else fail "render $f $tmpl differs from the rule text"; fi
	done
	for f in white zero; do
		if (RULES="$T/$f.yar" render_spec "$tmpl" "$T/$f-out") 2>"$T/err"; then
			fail "render $f $tmpl did not refuse"
		elif grep -q 'RULES is empty or holds only white space' "$T/err"; then pass "render $f $tmpl refused with the clear error"
		else fail "render $f $tmpl refused with another error: $(cat "$T/err")"; fi
	done
done

# Control: the check can fail. A wrong rule block must not equal the rule text.
printf 'rule B\n' >"$T/other.yar"
if rules_block "$T/normal-collector-linux.yaml.tmpl" | cmp -s - "$T/other.yar"; then
	fail "control: a different rule text compared equal"
else pass "control: a different rule text compares different"; fi

# --- cleanup: a build step fails after the work folder exists.
# The stub builder passes "config generate", records what it sees, and fails
# at "tools upload". TMPDIR points at a folder that the test owns.
mkdir -p "$T/cache" "$T/tmp"
cat >"$T/cache/velociraptor-v0.77.4-linux-amd64" <<STUB
#!/usr/bin/env bash
case "\$*" in
*"config generate"*) printf 'Datastore:\n  location: /x\n  filestore_directory: /x\n' ;;
*"tools upload"*) ls -d "$T"/tmp/tmp.* >"$T/seen" 2>/dev/null || true; exit 1 ;;
esac
STUB
chmod +x "$T/cache/velociraptor-v0.77.4-linux-amd64"
echo base-musl >"$T/cache/velociraptor-v0.77.4-linux-amd64-musl"
echo base-win >"$T/cache/velociraptor-v0.77.4-windows-amd64.exe"
(cd "$T/cache" && sha256sum velociraptor-v0.77.4-linux-amd64 velociraptor-v0.77.4-linux-amd64-musl velociraptor-v0.77.4-windows-amd64.exe) >"$T/pins"

if (export TMPDIR="$T/tmp"; PINS_FILE="$T/pins" VR_CACHE="$T/cache" RULES="$T/normal.yar"; setup_traps; build_collectors "$T/out") 2>"$T/err"; then
	fail "cleanup: the stub build did not fail"
elif ! grep -q 'tools upload failed' "$T/err"; then
	fail "cleanup: failed at an unexpected step: $(cat "$T/err")"
else
	# Control: the stub saw a work folder while the build ran.
	if [ -s "$T/seen" ]; then pass "cleanup control: a work folder existed during the build"
	else fail "cleanup control: no work folder seen during the build, so the test cannot detect one"; fi
	if [ -z "$(ls -A "$T/tmp")" ]; then pass "cleanup: no work folder after the failure"
	else fail "cleanup: left behind: $(ls -A "$T/tmp")"; fi
fi

# --- control: the environment cannot change the pins. Run release.sh as a
# program with VR_PINS set to a pin file that matches the stub binaries. It must
# refuse, because the stub binaries do not match the real pins.
if VR_PINS="$T/pins" TMPDIR="$T/tmp" VR_CACHE="$T/cache" RULES="$T/normal.yar" "$REL" collectors "$T/out2" 2>"$T/err"; then
	fail "env pins: the stub build passed"
elif grep -q 'differs from packaging/velociraptor.sha256' "$T/err"; then pass "env pins: VR_PINS in the environment is ignored, the stub binary is refused"
else fail "env pins: refused for another reason: $(cat "$T/err")"; fi

[ "$fails" -eq 0 ] || { echo "release-test: $fails failure(s)" >&2; exit 1; }
echo "release-test: PASS"
