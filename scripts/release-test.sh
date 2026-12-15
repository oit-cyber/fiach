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

# --- release key: build_kit refuses a release.pub with no valid key, and
# make sign refuses a signing key that differs. A throwaway key made in the
# test folder is the positive control. No real key is used.
ssh-keygen -q -t ed25519 -N '' -C lab-a -f "$T/keya"
ssh-keygen -q -t ed25519 -N '' -C lab-b -f "$T/keyb"
printf '# comment only\n' >"$T/pub-empty"
printf '# c\n\n%s\n' "$(cat "$T/keya.pub")" >"$T/pub-good"
printf '%s\n%s\n' "$(cat "$T/keya.pub")" "$(cat "$T/keyb.pub")" >"$T/pub-two"
printf 'ssh-ed25519 AAAAnotakey lab\n' >"$T/pub-bad"
printf 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7 lab\n' >"$T/pub-rsa"
sed 's/ lab-a$/ renamed/' "$T/keya.pub" >"$T/keya-renamed.pub"

if (check_release_key "$T/pub-good") 2>"$T/err"; then pass "release key: a valid key loads"
else fail "release key: control: a valid key was refused: $(cat "$T/err")"; fi
for f in empty two bad rsa; do
	if (check_release_key "$T/pub-$f") 2>"$T/err"; then
		fail "release key: $f was not refused"
	elif grep -q 'internal/release/release.pub holds no valid release key' "$T/err"; then pass "release key: $f refused with the clear error"
	else fail "release key: $f refused with another error: $(cat "$T/err")"; fi
done

# CR and space faults: the same inputs as TestParseKeyFile_RefusesCRAndSpace in
# internal/release. Each refusal names its cause and the line number, as the Go
# parser does. A comment or blank line with CR or space is no key line.
keyline="$(cat "$T/keya.pub")"
printf '# c\n%s\r\n' "$keyline" >"$T/pub-crlf"
printf '# c\n  %s\n' "$keyline" >"$T/pub-lead"
printf '\t%s\n' "$keyline" >"$T/pub-leadtab"
printf '# c\n%s \n' "$keyline" >"$T/pub-trail"
printf '# c\n%s\t\n' "$keyline" >"$T/pub-trailtab"
printf '# c\r\n\r\n  # d\n%s\n' "$keyline" >"$T/pub-crcomment"
if (check_release_key "$T/pub-crcomment") 2>"$T/err"; then pass "release key: CR on a comment or blank line loads"
else fail "release key: control: CR on a comment line was refused: $(cat "$T/err")"; fi
while IFS='|' read -r f want; do
	if (check_release_key "$T/pub-$f") 2>"$T/err"; then
		fail "release key: $f was not refused"
	elif grep -qF "$want" "$T/err"; then pass "release key: $f refused with its cause"
	else fail "release key: $f refused with another error: $(cat "$T/err")"; fi
done <<'CASES'
crlf|key line 2 holds a CR byte (CRLF line ending)
lead|key line 2 has leading or trailing space
leadtab|key line 1 has leading or trailing space
trail|key line 2 has leading or trailing space
trailtab|key line 2 has leading or trailing space
CASES

if (verify_sign_key "$T/keya.pub" "$T/pub-good") 2>"$T/err"; then pass "sign key: the same key passes"
else fail "sign key: control: the same key was refused: $(cat "$T/err")"; fi
if (verify_sign_key "$T/keya-renamed.pub" "$T/pub-good") 2>"$T/err"; then pass "sign key: a different comment passes"
else fail "sign key: a different comment was refused: $(cat "$T/err")"; fi
if (verify_sign_key "$T/keyb.pub" "$T/pub-good") 2>"$T/err"; then
	fail "sign key: a different key was not refused"
elif grep -q 'RELEASE_KEY is not the key in internal/release/release.pub' "$T/err"; then pass "sign key: a different key refused with the clear error"
else fail "sign key: refused with another error: $(cat "$T/err")"; fi
if (verify_sign_key "$T/keya.pub" "$T/pub-empty") 2>"$T/err"; then fail "sign key: an empty release.pub was not refused"
else pass "sign key: an empty release.pub is refused"; fi

# --- Go version: the build and the check stop unless "go env GOVERSION"
# equals the toolchain line of go.mod. A stub go on PATH gives another version.
want_go="$(awk '$1 == "toolchain" { print $2 }' "$ROOT/go.mod")"
mkdir -p "$T/stubbin"
cat >"$T/stubbin/go" <<'STUB'
#!/usr/bin/env bash
[ "$*" = "env GOVERSION" ] && { echo go1.0.0; exit 0; }
exit 1
STUB
chmod +x "$T/stubbin/go"
if (check_go_version) 2>"$T/err"; then pass "go version: the real toolchain ($want_go) passes"
else fail "go version: control: the real toolchain was refused: $(cat "$T/err")"; fi
if (PATH="$T/stubbin:$PATH"; check_go_version) 2>"$T/err"; then fail "go version: go1.0.0 was not refused"
elif grep -q "Go version go1.0.0 differs from the toolchain line of go.mod ($want_go)" "$T/err"; then pass "go version: a different version refused with the clear error"
else fail "go version: refused with another error: $(cat "$T/err")"; fi

# --- kit compare: rebuilt binaries must equal the SHA-256 lines of the kit.
names="fiach-linux-amd64 fiach-windows-amd64.exe fiach-darwin-arm64"
mkdir -p "$T/rebuilt"
for n in $names; do echo "bin $n" >"$T/rebuilt/$n"; done
(cd "$T" && for n in $names; do echo "$(sha256sum "rebuilt/$n" | cut -d' ' -f1)  bin/$n"; done) >"$T/sums-good"
if (compare_with_kit "$T/rebuilt" "$T/sums-good") 2>"$T/err"; then pass "kit compare: equal binaries pass"
else fail "kit compare: control: equal binaries were refused: $(cat "$T/err")"; fi
sed 's/^./0/' "$T/sums-good" >"$T/sums-bad"
if (compare_with_kit "$T/rebuilt" "$T/sums-bad") 2>"$T/err"; then fail "kit compare: a different hash was not refused"
elif grep -q 'differs from the shipped kit' "$T/err"; then pass "kit compare: a different hash refused with the clear error"
else fail "kit compare: refused with another error: $(cat "$T/err")"; fi
grep -v windows "$T/sums-good" >"$T/sums-short"
if (compare_with_kit "$T/rebuilt" "$T/sums-short") 2>"$T/err"; then fail "kit compare: a missing line was not refused"
elif grep -q 'no SHA-256 line' "$T/err"; then pass "kit compare: a missing line refused with the clear error"
else fail "kit compare: refused with another error: $(cat "$T/err")"; fi
if (compare_with_kit "$T/rebuilt" "$T/no-such-sums") 2>"$T/err"; then fail "kit compare: a missing kit was not refused"
elif grep -q 'no shipped kit' "$T/err"; then pass "kit compare: a missing kit refused with the clear error"
else fail "kit compare: refused with another error: $(cat "$T/err")"; fi

# --- action switches: no artifact or template sets KillProcess or DumpProcess
# to a true value. The control files set one, so the check can fail.
if (check_no_action_switches "$ROOT"/artifacts/Custom.Fiach.*.yaml "$ROOT"/packaging/collector-*.yaml.tmpl) 2>"$T/err"; then
	pass "action switches: the repo files set none"
else fail "action switches: the repo files were refused: $(cat "$T/err")"; fi
# The cases are the files that internal/ingest/velociraptor tests too: "hit-"
# must be refused and "ok-" must pass.
for c in "$ROOT"/internal/ingest/velociraptor/testdata/actionswitch/*.txt; do
	n="$(basename "$c")"
	case "$n" in
	hit-*)
		if (check_no_action_switches "$c") 2>"$T/err"; then fail "action switches: control: $n was not refused"
		elif grep -q 'sets an action switch' "$T/err"; then pass "action switches: control: $n refused"
		else fail "action switches: $n refused with another error: $(cat "$T/err")"; fi ;;
	ok-*)
		if (check_no_action_switches "$c") 2>"$T/err"; then pass "action switches: $n passes"
		else fail "action switches: $n was refused: $(cat "$T/err")"; fi ;;
	*) fail "action switches: $n starts with neither hit- nor ok-" ;;
	esac
done
# Fail closed: no file, an unmatched glob (it stays literal), an unreadable
# path and no argument are all refused, never passed.
if (check_no_action_switches) 2>"$T/err"; then fail "action switches: no argument passed"
else pass "action switches: no argument refused"; fi
if (check_no_action_switches "$T/no-such/*.yaml") 2>"$T/err"; then fail "action switches: an unmatched glob passed"
elif grep -q 'cannot read' "$T/err"; then pass "action switches: an unmatched glob refused"
else fail "action switches: an unmatched glob refused with another error: $(cat "$T/err")"; fi
if (check_no_action_switches "$T") 2>"$T/err"; then fail "action switches: a folder passed"
else pass "action switches: a folder refused"; fi

# --- CVE bundle: build_cve reads a scratch git checkout of the synthetic
# cvelistV5 tree, and sign_kit signs with the throwaway key keya. The commit and
# author dates are fixed, so the checkout has the same commit date on every run.
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid
export GIT_AUTHOR_DATE="2026-12-01T10:20:30+00:00" GIT_COMMITTER_DATE="2026-12-01T10:20:30+00:00"
# The scratch commits and tags below must not depend on the user's global git
# config: a global commit.gpgsign asks a signing agent, and a locked or slow
# agent then fails the test for no fault in the release script.
export GIT_CONFIG_COUNT=2 GIT_CONFIG_KEY_0=commit.gpgsign GIT_CONFIG_VALUE_0=false GIT_CONFIG_KEY_1=tag.gpgsign GIT_CONFIG_VALUE_1=false
mkdir -p "$T/cve-scratch"
make_checkout() { # DIR: a clean git checkout of the synthetic tree, top level at DIR
	mkdir -p "$1"
	cp -r "$ROOT/internal/cve/testdata/cvelist/." "$1/"
	git -C "$1" init -q
	git -C "$1" add -A
	git -C "$1" commit -q -m synthetic
}
make_checkout "$T/cve-scratch/clean"
want_commit="$(git -C "$T/cve-scratch/clean" rev-parse HEAD)"
want_date="2026-12-01T10:20:30Z"

# Each refusal runs against its own copy of the clean checkout, so one failed
# case cannot change the next. A fresh copy of the clean one is the control.
copy_checkout() { cp -r "$T/cve-scratch/clean" "$1"; }
refuse_cve() { # NAME DIR WORDS: build_cve must refuse with WORDS in the error
	local name="$1" dir="$2" words="$3"
	rm -rf "$T/cve-kit-refused"; mkdir -p "$T/cve-kit-refused"
	if (CVELIST_DIR="$dir" build_cve "$T/cve-kit-refused") 2>"$T/err"; then fail "build_cve: $name was not refused"
	elif grep -qF "$words" "$T/err"; then pass "build_cve: $name refused with the clear error"
	else fail "build_cve: $name refused with another error: $(cat "$T/err")"; fi
}
if (unset CVELIST_DIR; build_cve "$T/cve-kit-refused") 2>"$T/err"; then fail "build_cve: an unset CVELIST_DIR was not refused"
elif grep -q 'set CVELIST_DIR' "$T/err"; then pass "build_cve: an unset CVELIST_DIR refused with the clear error"
else fail "build_cve: an unset CVELIST_DIR refused with another error: $(cat "$T/err")"; fi
refuse_cve "an empty CVELIST_DIR" "" "set CVELIST_DIR"
mkdir -p "$T/cve-scratch/plain"
cp -r "$ROOT/internal/cve/testdata/cvelist/." "$T/cve-scratch/plain/"
refuse_cve "a folder with no git checkout" "$T/cve-scratch/plain" "not a git checkout"
refuse_cve "a folder below the top of a checkout" "$T/cve-scratch/clean/cves" "not the top of a git checkout"
copy_checkout "$T/cve-scratch/modified"
printf '\n' >>"$T/cve-scratch/modified/cves/delta.json"
refuse_cve "a modified tracked file" "$T/cve-scratch/modified" "local changes or untracked"
copy_checkout "$T/cve-scratch/untracked"
echo extra >"$T/cve-scratch/untracked/extra.txt"
refuse_cve "an untracked file" "$T/cve-scratch/untracked" "local changes or untracked"
# Changes that plain "git status --porcelain" hides. Each case has a control: the
# same setting on a clean checkout must still build (checked after the refusals).
copy_checkout "$T/cve-scratch/ignored"
echo '*.skipme' >>"$T/cve-scratch/ignored/.git/info/exclude"
echo extra >"$T/cve-scratch/ignored/extra.skipme"
refuse_cve "an ignored file" "$T/cve-scratch/ignored" "local changes or untracked"
copy_checkout "$T/cve-scratch/skipwt"
git -C "$T/cve-scratch/skipwt" update-index --skip-worktree cves/delta.json
printf '\n' >>"$T/cve-scratch/skipwt/cves/delta.json"
refuse_cve "a skip-worktree file" "$T/cve-scratch/skipwt" "assume-unchanged or skip-worktree"
copy_checkout "$T/cve-scratch/assume"
git -C "$T/cve-scratch/assume" update-index --assume-unchanged cves/delta.json
refuse_cve "an assume-unchanged file" "$T/cve-scratch/assume" "assume-unchanged or skip-worktree"
copy_checkout "$T/cve-scratch/noshow"
git -C "$T/cve-scratch/noshow" config status.showUntrackedFiles no
echo extra >"$T/cve-scratch/noshow/extra.txt"
refuse_cve "an untracked file with status.showUntrackedFiles=no" "$T/cve-scratch/noshow" "local changes or untracked"
# git fails for "ls-files" only. The stub is first on PATH. The check must refuse:
# a failed git is no proof of "no hidden files". The clean checkout is the control.
mkdir -p "$T/gitstub"
real_git="$(command -v git)"
cat >"$T/gitstub/git" <<STUB
#!/usr/bin/env bash
for a in "\$@"; do [ "\$a" = ls-files ] && { echo "stub: ls-files failed" >&2; exit 128; }; done
exec "$real_git" "\$@"
STUB
chmod +x "$T/gitstub/git"
rm -rf "$T/cve-kit-refused"; mkdir -p "$T/cve-kit-refused"
if (PATH="$T/gitstub:$PATH" CVELIST_DIR="$T/cve-scratch/clean" build_cve "$T/cve-kit-refused") 2>"$T/err"; then fail "build_cve: a failed git ls-files was not refused"
elif grep -q 'git ls-files failed' "$T/err"; then pass "build_cve: a failed git ls-files refused with the clear error"
else fail "build_cve: a failed git ls-files refused with another error: $(cat "$T/err")"; fi

# A submodule change and a mode change are hidden by submodule.<name>.ignore=all
# and core.fileMode=false. Both must be refused. The unchanged copy is the control.
mkdir -p "$T/subrepo"
git -C "$T/subrepo" init -q
echo s >"$T/subrepo/f"
git -C "$T/subrepo" add f
git -C "$T/subrepo" commit -q -m sub
copy_checkout "$T/cve-scratch/sub-clean"
git -C "$T/cve-scratch/sub-clean" -c protocol.file.allow=always submodule add -q "$T/subrepo" sub 2>/dev/null
git -C "$T/cve-scratch/sub-clean" commit -q -m addsub
git -C "$T/cve-scratch/sub-clean" config submodule.sub.ignore all
cp -r "$T/cve-scratch/sub-clean" "$T/cve-scratch/sub-dirty"
echo changed >>"$T/cve-scratch/sub-dirty/sub/f"
refuse_cve "a changed submodule with submodule.sub.ignore=all" "$T/cve-scratch/sub-dirty" "local changes or untracked"
copy_checkout "$T/cve-scratch/mode"
git -C "$T/cve-scratch/mode" config core.fileMode false
chmod +x "$T/cve-scratch/mode/cves/delta.json"
refuse_cve "a mode change with core.fileMode=false" "$T/cve-scratch/mode" "local changes or untracked"
rm -rf "$T/cve-kit-sub"; mkdir -p "$T/cve-kit-sub"
if (CVELIST_DIR="$T/cve-scratch/sub-clean" build_cve "$T/cve-kit-sub") 2>"$T/err"; then pass "build_cve: control: an unchanged submodule with ignore=all builds"
else fail "build_cve: control: an unchanged submodule was refused: $(cat "$T/err")"; fi

copy_checkout "$T/cve-scratch/noshow-clean"
git -C "$T/cve-scratch/noshow-clean" config status.showUntrackedFiles no
echo '*.skipme' >>"$T/cve-scratch/noshow-clean/.git/info/exclude"
mkdir -p "$T/cve-kit-noshow"
if (CVELIST_DIR="$T/cve-scratch/noshow-clean" build_cve "$T/cve-kit-noshow") 2>"$T/err"; then pass "build_cve: control: a clean checkout with those settings builds"
else fail "build_cve: control: a clean checkout with those settings was refused: $(cat "$T/err")"; fi

# The commit date is the UTC time. This commit is made at +1100 on the next
# calendar day, so a date that kept the local time or day would differ.
copy_checkout "$T/cve-scratch/tz"
(cd "$T/cve-scratch/tz" && echo more >>cves/delta.json &&
	GIT_AUTHOR_DATE="2026-12-02T07:05:09+11:00" GIT_COMMITTER_DATE="2026-12-02T07:05:09+11:00" git commit -q -a -m tz)
mkdir -p "$T/cve-kit-tz"
if (CVELIST_DIR="$T/cve-scratch/tz" build_cve "$T/cve-kit-tz") 2>"$T/err"; then
	if gzip -dc "$T/cve-kit-tz/cve/cve.jsonl.gz" | grep -qF '"2026-12-01T20:05:09Z"' &&
		! gzip -dc "$T/cve-kit-tz/cve/cve.jsonl.gz" | grep -qF '2026-12-02'; then pass "build_cve: a +1100 commit date is passed as UTC with Z"
	else fail "build_cve: a +1100 commit date was not converted to UTC"; fi
else fail "build_cve: the +1100 checkout was refused: $(cat "$T/err")"; fi

# build_kit checks CVELIST_DIR before it makes the kit folder or builds a binary.
# A scratch git repo is the repo root, with a tag at HEAD and a good release key.
mkdir -p "$T/fakeroot"
git -C "$T/fakeroot" init -q
echo x >"$T/fakeroot/f"
git -C "$T/fakeroot" add f
git -C "$T/fakeroot" commit -q -m x
git -C "$T/fakeroot" tag v1.2.3
kit_dirty() { (ROOT="$T/fakeroot" RELEASE_PUB="$T/pub-good" VERSION=v1.2.3 RULES="$T/normal.yar" CVELIST_DIR="$1" build_kit) 2>"$T/err"; }
if kit_dirty "$T/cve-scratch/untracked" >/dev/null; then fail "build_kit: a dirty CVELIST_DIR was not refused"
elif ! grep -q 'local changes or untracked' "$T/err"; then fail "build_kit: a dirty CVELIST_DIR refused with another error: $(cat "$T/err")"
elif [ -e "$T/fakeroot/dist" ]; then fail "build_kit: made the kit folder before it checked CVELIST_DIR"
else pass "build_kit: a dirty CVELIST_DIR is refused before the kit folder exists"; fi
# Control: with a clean checkout the build goes on and makes the kit folder.
if kit_dirty "$T/cve-scratch/clean" >/dev/null; then fail "build_kit: control: the fake root built a kit"
elif [ -d "$T/fakeroot/dist/fiach-kit-v1.2.3" ]; then pass "build_kit: control: a clean CVELIST_DIR goes on to the kit folder"
else fail "build_kit: control: no kit folder with a clean CVELIST_DIR: $(cat "$T/err")"; fi

# A kit path that is relative, or a file name that starts with "-", must work.
mkdir -p "$T/cve-kit-rel"
if (cd "$T" && CVELIST_DIR="$T/cve-scratch/clean" build_cve cve-kit-rel) 2>"$T/err" && [ -s "$T/cve-kit-rel/cve/cve.jsonl.gz" ]; then pass "build_cve: a relative kit path works"
else fail "build_cve: a relative kit path failed: $(cat "$T/err")"; fi
mkdir -p "$T/dash-kit"
echo d >"$T/dash-kit/-dash"
if (write_sums "$T/dash-kit") 2>"$T/err" && grep -q '  -dash$' "$T/dash-kit/SHA256SUMS"; then pass "write_sums: a file name that starts with - is listed"
else fail "write_sums: a file name that starts with - failed: $(cat "$T/err")"; fi

# Control: the clean checkout builds, so each refusal above came from its cause.
mkdir -p "$T/cve-kit"
if (CVELIST_DIR="$T/cve-scratch/clean" build_cve "$T/cve-kit") 2>"$T/err"; then pass "build_cve: the clean checkout builds"
else fail "build_cve: control: the clean checkout was refused: $(cat "$T/err")"; fi
if gzip -dc "$T/cve-kit/cve/cve.jsonl.gz" 2>/dev/null | grep -qF "$want_commit" &&
	gzip -dc "$T/cve-kit/cve/cve.jsonl.gz" 2>/dev/null | grep -qF "$want_date"; then pass "build_cve: the bundle records the commit and its UTC date"
else fail "build_cve: the bundle lacks the commit or its date"; fi
if cmp -s "$T/cve-kit/cve/aliases.csv" "$ROOT/packaging/cve-aliases.csv"; then pass "build_cve: aliases.csv equals packaging/cve-aliases.csv"
else fail "build_cve: aliases.csv differs from packaging/cve-aliases.csv"; fi
# A second build into the same kit must not replace the bundle.
if (CVELIST_DIR="$T/cve-scratch/clean" build_cve "$T/cve-kit") 2>"$T/err"; then fail "build_cve: an existing bundle was replaced"
else pass "build_cve: an existing bundle is refused"; fi

# --- sign_kit: the kit holds the bundle, the aliases and two other files.
mkdir -p "$T/cve-kit/bin"
echo readme >"$T/cve-kit/README.txt"
echo bin >"$T/cve-kit/bin/fiach"
write_sums "$T/cve-kit"
if grep -q 'cve/cve.jsonl.gz.sig' "$T/cve-kit/SHA256SUMS"; then fail "write_sums: listed a signature before signing"
else pass "write_sums: no .sig line before signing"; fi
if [ "$(awk '{print $2}' "$T/cve-kit/SHA256SUMS")" = "$(awk '{print $2}' "$T/cve-kit/SHA256SUMS" | LC_ALL=C sort)" ]; then pass "write_sums: the paths are sorted"
else fail "write_sums: the paths are not sorted"; fi

# sign_kit signs only the kit that the build wrote. Each case works on a copy.
no_sigs() { [ ! -e "$1/cve/cve.jsonl.gz.sig" ] && [ ! -e "$1/SHA256SUMS.sig" ]; }
refuse_sign() { # NAME KIT WORDS
	if (RELEASE_PUB="$T/pub-good"; sign_kit "$2" "$T/keya.pub") 2>"$T/err"; then fail "sign_kit: $1 was not refused"
	elif ! grep -qF "$3" "$T/err"; then fail "sign_kit: $1 refused with another error: $(cat "$T/err")"
	elif ! no_sigs "$2"; then fail "sign_kit: $1 left a signature file"
	else pass "sign_kit: $1 refused with no signature file"; fi
}
cp -r "$T/cve-kit" "$T/kit-changed"
echo tampered >>"$T/kit-changed/bin/fiach"
refuse_sign "a file changed after the build" "$T/kit-changed" "SHA256SUMS"
cp -r "$T/cve-kit" "$T/kit-added"
echo new >"$T/kit-added/extra.txt"
refuse_sign "a file added after the build" "$T/kit-added" "SHA256SUMS"
cp -r "$T/cve-kit" "$T/kit-noalias"
rm "$T/kit-noalias/cve/aliases.csv"
write_sums "$T/kit-noalias"
refuse_sign "a kit without cve/aliases.csv" "$T/kit-noalias" "aliases.csv"

# The compare after the bundle signature fails: an ssh-keygen stub signs, then
# changes a kit file, so the new SHA256SUMS differs by more than the .sig line.
# SHA256SUMS must stay byte-identical, and no signature file may remain.
mkdir -p "$T/sshstub"
real_ssh="$(command -v ssh-keygen)"
cat >"$T/sshstub/ssh-keygen" <<STUB
#!/usr/bin/env bash
"$real_ssh" "\$@" || exit \$?
case "\$*" in *fiach-cve@oit-cyber*) echo late >>"\$STUB_TOUCH" ;; esac
STUB
chmod +x "$T/sshstub/ssh-keygen"
cp -r "$T/cve-kit" "$T/kit-late"
cp "$T/kit-late/SHA256SUMS" "$T/sums-before"
if (export PATH="$T/sshstub:$PATH" STUB_TOUCH="$T/kit-late/bin/fiach"; RELEASE_PUB="$T/pub-good"; sign_kit "$T/kit-late" "$T/keya.pub") 2>"$T/err"; then fail "sign_kit: a late change to the kit was not refused"
elif ! grep -q 'differs from the old one' "$T/err"; then fail "sign_kit: a late change refused with another error: $(cat "$T/err")"
elif ! cmp -s "$T/sums-before" "$T/kit-late/SHA256SUMS"; then fail "sign_kit: a refused sign changed SHA256SUMS"
elif ! no_sigs "$T/kit-late"; then fail "sign_kit: a refused sign left a signature file"
else pass "sign_kit: a late change refused, SHA256SUMS restored, no signature file"; fi

# A signing key that is not the release key is refused before any signature.
if (RELEASE_PUB="$T/pub-good"; sign_kit "$T/cve-kit" "$T/keyb.pub") 2>"$T/err"; then fail "sign_kit: a different key was not refused"
elif grep -q 'RELEASE_KEY is not the key' "$T/err" && [ ! -e "$T/cve-kit/cve/cve.jsonl.gz.sig" ]; then pass "sign_kit: a different key refused before any signature"
else fail "sign_kit: a different key refused with another error: $(cat "$T/err")"; fi
# Environment variables cannot change a namespace: the script sets both fixed.
if env CVE_NAMESPACE=evil RELEASE_NAMESPACE=evil bash -c 'source "$1"; RELEASE_PUB="$2"; sign_kit "$3" "$4"' _ "$REL" "$T/pub-good" "$T/cve-kit" "$T/keya.pub" 2>"$T/err"; then
	pass "sign_kit: the same key signs"
else fail "sign_kit: control: the release key was refused: $(cat "$T/err")"; fi

printf 'fiach-release %s\n' "$(awk '{print $1, $2}' "$T/keya.pub")" >"$T/allowed"
verify_sig() { # FILE SIG NAMESPACE
	ssh-keygen -Y verify -f "$T/allowed" -I fiach-release -n "$3" -s "$2" <"$1" >/dev/null 2>&1
}
kit="$T/cve-kit"
if verify_sig "$kit/cve/cve.jsonl.gz" "$kit/cve/cve.jsonl.gz.sig" fiach-cve@oit-cyber; then pass "sign_kit: the bundle signature verifies under fiach-cve@oit-cyber"
else fail "sign_kit: the bundle signature does not verify under fiach-cve@oit-cyber"; fi
if verify_sig "$kit/cve/cve.jsonl.gz" "$kit/cve/cve.jsonl.gz.sig" fiach-release@oit-cyber; then fail "sign_kit: the bundle signature verifies under fiach-release@oit-cyber"
else pass "sign_kit: the bundle signature is refused under fiach-release@oit-cyber"; fi
if verify_sig "$kit/SHA256SUMS" "$kit/SHA256SUMS.sig" fiach-release@oit-cyber; then pass "sign_kit: SHA256SUMS.sig verifies under fiach-release@oit-cyber"
else fail "sign_kit: SHA256SUMS.sig does not verify under fiach-release@oit-cyber"; fi
if verify_sig "$kit/SHA256SUMS" "$kit/SHA256SUMS.sig" fiach-cve@oit-cyber; then fail "sign_kit: SHA256SUMS.sig verifies under fiach-cve@oit-cyber"
else pass "sign_kit: SHA256SUMS.sig is refused under fiach-cve@oit-cyber"; fi
if grep -q ' cve/cve.jsonl.gz.sig$' "$kit/SHA256SUMS"; then pass "sign_kit: SHA256SUMS lists cve/cve.jsonl.gz.sig"
else fail "sign_kit: SHA256SUMS does not list cve/cve.jsonl.gz.sig"; fi
if grep -qE ' (SHA256SUMS|SHA256SUMS.sig)$' "$kit/SHA256SUMS"; then fail "sign_kit: SHA256SUMS lists itself or its signature"
else pass "sign_kit: SHA256SUMS lists neither itself nor its signature"; fi
if (cd "$kit" && sha256sum -c SHA256SUMS >/dev/null 2>&1); then pass "sign_kit: sha256sum -c accepts SHA256SUMS"
else fail "sign_kit: sha256sum -c refuses SHA256SUMS"; fi
# Control: the check can fail. A changed bundle byte must be caught.
cp "$kit/cve/cve.jsonl.gz" "$T/bundle-saved"
echo x >>"$kit/cve/cve.jsonl.gz"
if (cd "$kit" && sha256sum -c SHA256SUMS >/dev/null 2>&1); then fail "sign_kit: control: sha256sum -c accepted a changed bundle"
else pass "sign_kit: control: sha256sum -c refuses a changed bundle"; fi
cp "$T/bundle-saved" "$kit/cve/cve.jsonl.gz"
# A second signing must not replace a signature.
if (RELEASE_PUB="$T/pub-good"; sign_kit "$kit" "$T/keya.pub") 2>"$T/err"; then fail "sign_kit: an existing signature was replaced"
else pass "sign_kit: an existing signature is refused"; fi

# --- no action artifact in the triage definitions folder. velociraptor
# --definitions loads every subfolder too, so the check reads every file
# under the folder, not only the top level.
if (check_no_action_artifacts "$ROOT/artifacts") 2>"$T/err"; then
	pass "action artifacts: the triage folder holds none"
else fail "action artifacts: the triage folder was refused: $(cat "$T/err")"; fi
mk_defs() { # NAME: a copy of artifacts/ to change
	rm -rf -- "$T/defs-$1"
	cp -r -- "$ROOT/artifacts" "$T/defs-$1"
	echo "$T/defs-$1"
}
d="$(mk_defs kill-in-sub)"; mkdir -p "$d/actions"; cp -- "$ROOT/actions/Custom.Fiach.Kill.yaml" "$d/actions/"
d2="$(mk_defs pskill)"; mkdir -p "$d2/x/y"; printf 'name: Custom.Other\nsources:\n  - query: SELECT pskill(pid=1) FROM scope()\n' >"$d2/x/y/other.yaml"
d3="$(mk_defs name-only)"; printf 'name: Custom.Fiach.Isolate\n' >"$d3/renamed.txt"
d4="$(mk_defs rm)"; printf 'LET r <= rm(filename=Path)\n' >"$d4/Custom.Fiach.Extra.yaml"
for d in "$d" "$d2" "$d3" "$d4"; do
	if (check_no_action_artifacts "$d") 2>"$T/err"; then fail "action artifacts: control: $(basename "$d") was not refused"
	elif grep -q 'holds an action' "$T/err"; then pass "action artifacts: control: $(basename "$d") refused"
	else fail "action artifacts: $(basename "$d") refused with another error: $(cat "$T/err")"; fi
done
# Fail closed: an empty folder, a missing folder and no argument.
mkdir -p "$T/defs-empty"
for arg in "$T/defs-empty" "$T/defs-missing" ""; do
	if (check_no_action_artifacts $arg) 2>"$T/err"; then fail "action artifacts: '${arg##*/}' passed"
	else pass "action artifacts: '${arg##*/}' refused"; fi
done

[ "$fails" -eq 0 ] || { echo "release-test: $fails failure(s)" >&2; exit 1; }
echo "release-test: PASS"
