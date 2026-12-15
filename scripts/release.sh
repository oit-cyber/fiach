#!/usr/bin/env bash
# Builds the Fiach release kit. Modes:
#   release.sh                  full kit into dist/ (needs VERSION, RULES, VR_CACHE)
#   release.sh bins OUTDIR      the three Fiach binaries only (used by release-check)
#   release.sh collectors OUTDIR  the two collectors only (needs RULES, VR_CACHE)
#   release.sh check-go           refuse unless the Go version equals the toolchain line of go.mod
#   release.sh compare-kit BINDIR SUMS  refuse unless the binaries in BINDIR equal the bin/ lines of SUMS
#   release.sh sign-key KEYFILE   refuse unless KEYFILE holds the key of internal/release/release.pub
#   release.sh sign-kit KITDIR KEYFILE  check KEYFILE, sign the CVE bundle, list its .sig, sign SHA256SUMS
# The full kit needs CVELIST_DIR too: a clean git checkout of cvelistV5.
# The build makes no network call: GOPROXY=off, GOTOOLCHAIN=local, and the
# collectors take their base binaries from VR_CACHE.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# The pin file is a fixed path, never read from the environment: a value there
# could pin a changed binary into a signed kit. release-test.sh sources this
# script and sets the variable in its own shell, which no other process sees.
PINS_FILE="$ROOT/packaging/velociraptor.sha256"
VR_VERSION="v0.77.4"
VR_BUILDER="velociraptor-${VR_VERSION}-linux-amd64"

die() { echo "release: $*" >&2; exit 1; }

# Every private work folder (it holds throwaway keys) goes in WORK_DIRS and is
# removed on any exit, a failed step or a signal. INT and TERM call exit, so
# the EXIT trap runs for them too.
WORK_DIRS=()
cleanup() {
	local d
	# Try every folder: one failed rm must not leave the later ones behind.
	for d in "${WORK_DIRS[@]}"; do rm -rf -- "$d" || echo "release: could not remove $d" >&2; done
}
# Called by the main program only, so that sourcing this file sets no trap.
setup_traps() {
	trap cleanup EXIT
	trap 'exit 130' INT
	trap 'exit 143' TERM
}

# Absolute path of an existing file, so a later cd cannot break it.
abs_file() {
	[ -f "$1" ] || die "not a file: $1"
	echo "$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
}

# check_vr_binary NAME: the file in VR_CACHE must match the pinned SHA-256.
check_vr_binary() {
	local name="$1" want got
	[ -f "$VR_CACHE/$name" ] || die "missing in VR_CACHE: $name"
	want="$(awk -v n="$name" '$2 == n { print $1 }' "$PINS_FILE")"
	[ -n "$want" ] || die "no pinned SHA-256 for $name"
	got="$(sha256sum "$VR_CACHE/$name" | cut -d' ' -f1)"
	[ "$got" = "$want" ] || die "SHA-256 of $name differs from packaging/velociraptor.sha256"
}

RELEASE_PUB="$ROOT/internal/release/release.pub"

# key_fields FILE: "TYPE BASE64" of the one key line, comment ignored. Blank
# lines and lines that start with "#" are skipped, as in internal/release.
# It fails when the file holds no key line or more than one.
key_fields() {
	awk '/^[[:space:]]*(#|$)/ { next } { n++; if (n == 1) out = $1 " " $2 } END { if (n != 1) exit 1; print out }' "$1"
}

# key_line_fault FILE: print the cause and exit 1 when a key line holds a CR
# byte or has a space or tab at either end. Same rule, same words and same line
# number as parseKeyFile in internal/release: reject, never repair. Blank and
# comment lines are no key line. It stops at the second key line, as the Go
# parser does, because that file is refused for its key count.
key_line_fault() {
	awk '
	/^[[:space:]]*(#|$)/ { next }
	{
		n++
		if (n > 1) exit 0
		if (index($0, "\r") > 0) { printf "release: key line %d holds a CR byte (CRLF line ending)\n", NR; exit 1 }
		if ($0 ~ /^[ \t]/ || $0 ~ /[ \t]$/) { printf "release: key line %d has leading or trailing space\n", NR; exit 1 }
	}' "$1"
}

# check_release_key FILE: FILE must hold exactly one ssh-ed25519 key that
# ssh-keygen accepts. The Go side embeds the same file, so a kit that passes
# this check carries a key that loads.
check_release_key() {
	local fields fault
	fault="$(key_line_fault "$1")" || die "internal/release/release.pub: ${fault#release: }"
	fields="$(key_fields "$1" 2>/dev/null)" || die "internal/release/release.pub holds no valid release key"
	[ "${fields%% *}" = "ssh-ed25519" ] || die "internal/release/release.pub holds no valid release key"
	ssh-keygen -l -f /dev/stdin <<<"$fields x" >/dev/null 2>&1 || die "internal/release/release.pub holds no valid release key"
}

# verify_sign_key KEYFILE [PUBFILE]: the signing key must be the key in PUBFILE
# (default internal/release/release.pub), compared by type and base64 field.
verify_sign_key() {
	local pub="${2:-$RELEASE_PUB}" want got
	check_release_key "$pub"
	want="$(key_fields "$pub")"
	got="$(key_fields "$1" 2>/dev/null)" || die "RELEASE_KEY is not the key in internal/release/release.pub"
	[ "$got" = "$want" ] || die "RELEASE_KEY is not the key in internal/release/release.pub"
}

# check_go_version: a release is built with the toolchain that go.mod names.
# GOTOOLCHAIN=local stops go from fetching or switching to another one.
check_go_version() {
	local want got
	want="$(awk '$1 == "toolchain" { print $2 }' "$ROOT/go.mod")"
	[ -n "$want" ] || die "go.mod has no toolchain line"
	got="$(GOTOOLCHAIN=local go env GOVERSION)" || die "go env GOVERSION failed"
	[ "$got" = "$want" ] || die "Go version $got differs from the toolchain line of go.mod ($want)"
}

# compare_with_kit BINDIR SUMS: each rebuilt Fiach binary must equal the
# SHA-256 line "bin/NAME" in the SHA256SUMS of the shipped kit.
compare_with_kit() {
	local bindir="$1" sums="$2" name want got
	[ -f "$sums" ] || die "no shipped kit: $sums is missing"
	for name in fiach-linux-amd64 fiach-windows-amd64.exe fiach-darwin-arm64; do
		want="$(awk -v n="bin/$name" '$2 == n { print $1 }' "$sums")"
		[ -n "$want" ] || die "no SHA-256 line for bin/$name in $sums"
		got="$(sha256sum "$bindir/$name" | cut -d' ' -f1)"
		[ "$got" = "$want" ] || die "$name differs from the shipped kit"
		echo "equal to the shipped kit: $name $got"
	done
}

build_bins() {
	local out="$1"
	check_go_version
	mkdir -p "$out"
	export CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off GOFLAGS=-mod=vendor
	local target goos goarch name
	for target in linux/amd64/fiach-linux-amd64 windows/amd64/fiach-windows-amd64.exe darwin/arm64/fiach-darwin-arm64; do
		goos="${target%%/*}"
		goarch="$(echo "$target" | cut -d/ -f2)"
		name="${target##*/}"
		(cd "$ROOT" && GOOS="$goos" GOARCH="$goarch" go build -trimpath -buildvcs=true \
			-ldflags "-s -w -buildid=" -o "$out/$name" ./cmd/fiach)
	done
}

# check_no_action_switches FILE...: no file may set KillProcess or DumpProcess
# of a source artifact to a true value. Each one kills or dumps a process, and
# the kit only reads. Same rule and same cases as
# TestArtifacts_NeverSetActionSwitches. It fails closed: no argument, a file
# that is missing (an unmatched glob stays literal) or unreadable, and a grep
# error all stop the build. Only grep status 1, no match, means no switch.
# -z reads each file as one line, so a value on the next line is found.
check_no_action_switches() {
	local f rc
	[ "$#" -ge 1 ] || die "check_no_action_switches: no file to check"
	for f in "$@"; do
		[ -f "$f" ] && [ -r "$f" ] || die "cannot read $f for the action switch check"
		rc=0
		grep -qziE "(KillProcess|DumpProcess)[\"']?[[:space:]]*[:=][[:space:]]*[\"']?(y|yes|true|1)\b" "$f" || rc=$?
		case "$rc" in
		0) die "$f sets an action switch" ;;
		1) ;;
		*) die "grep failed with status $rc on $f" ;;
		esac
	done
}

# render_spec TEMPLATE OUT: the rule text goes under "Rules: |2", indented by
# five spaces. The indicator fixes the indent, so no rule text can change it.
render_spec() {
	local tmpl="$1" out="$2"
	grep -q '[^[:space:]]' "$RULES" || die "RULES is empty or holds only white space"
	awk 'FNR == NR { r[++n] = $0; next } /^@@RULES@@$/ { for (i = 1; i <= n; i++) print "     " r[i]; next } { print }' \
		"$RULES" "$ROOT/packaging/$tmpl" >"$out"
}

# build_collector OS TOOL BASE TEMPLATE OUTNAME OUTDIR
# Velociraptor repacks BASE (a file in VR_CACHE) into a collector. The tool
# upload and the build share one private datastore in a fresh folder.
build_collector() {
	local os="$1" tool="$2" base="$3" tmpl="$4" outname="$5" outdir="$6"
	local work vr cfg ds spec built
	work="$(mktemp -d)"
	WORK_DIRS+=("$work")
	vr="$VR_CACHE/$VR_BUILDER"
	cfg="$work/cfg.yaml"
	ds="$work/ds"
	spec="$work/spec.yaml"
	mkdir "$ds"

	"$vr" config generate >"$cfg" 2>"$work/config.log" || { cat "$work/config.log" >&2; die "config generate failed ($os)"; }
	sed -i -e "s#^  location: .*#  location: $ds#" -e "s#^  filestore_directory: .*#  filestore_directory: $ds#" "$cfg"
	grep -q "^  location: $ds\$" "$cfg" || { die "could not set the datastore location ($os)"; }

	render_spec "$tmpl" "$spec"

	if ! "$vr" -c "$cfg" tools upload --name "$tool" "$VR_CACHE/$base" >"$work/upload.log" 2>&1; then
		cat "$work/upload.log" >&2; die "tools upload failed ($os)"
	fi
	if ! "$vr" -c "$cfg" --definitions "$ROOT/artifacts" collector --datastore "$ds" "$spec" >"$work/collector.log" 2>&1; then
		cat "$work/collector.log" >&2; die "collector build failed ($os)"
	fi
	# Velociraptor exits 0 on some failures, so check that the file exists.
	built="$ds/Collector_$base"
	[ -s "$built" ] || { cat "$work/collector.log" >&2; die "no collector written ($os)"; }
	mkdir -p "$outdir"
	cp "$built" "$outdir/$outname"
	chmod 0755 "$outdir/$outname"
}

# check_no_action_artifacts DIR: die if any file under DIR, at any depth,
# holds an action artifact or an action step. velociraptor --definitions
# loads every subfolder of DIR, so the triage collector would carry it.
# The action artifacts live in actions/, beside artifacts/. execve is not
# refused: the triage Software artifact reads the package list with it.
check_no_action_artifacts() {
	local dir="${1:-}" f rc n=0
	[ -n "$dir" ] && [ -d "$dir" ] || die "check_no_action_artifacts: no folder to check"
	while IFS= read -r -d '' f; do
		n=$((n + 1))
		rc=0
		grep -qE 'Custom\.Fiach\.(Kill|Quarantine|Isolate)|pskill\(|(^|[^A-Za-z0-9_])rm\(|copy\(|upload_directory\(|(^|[^A-Za-z0-9_])nft([^A-Za-z0-9_]|$)' "$f" || rc=$?
		case "$rc" in
		0) die "$f holds an action artifact or step; action artifacts belong in actions/" ;;
		1) ;;
		*) die "grep failed with status $rc on $f" ;;
		esac
	done < <(find "$dir" -type f -print0)
	[ "$n" -gt 0 ] || die "check_no_action_artifacts: $dir holds no file"
}

build_collectors() {
	local out="$1"
	[ -n "${VR_CACHE:-}" ] || die "set VR_CACHE to the Velociraptor cache folder"
	[ -d "$VR_CACHE" ] || die "VR_CACHE is not a folder: $VR_CACHE"
	[ -n "${RULES:-}" ] || die "set RULES to the YARA rule file"
	RULES="$(abs_file "$RULES")"
	local f
	check_no_action_switches "$ROOT"/artifacts/Custom.Fiach.*.yaml "$ROOT"/packaging/collector-*.yaml.tmpl
	check_no_action_artifacts "$ROOT/artifacts"
	for f in "$VR_BUILDER" "$VR_BUILDER-musl" "velociraptor-${VR_VERSION}-windows-amd64.exe"; do
		check_vr_binary "$f"
	done
	build_collector Linux VelociraptorLinux "$VR_BUILDER-musl" collector-linux.yaml.tmpl fiach-collector-linux-amd64 "$out"
	build_collector Windows VelociraptorWindows "velociraptor-${VR_VERSION}-windows-amd64.exe" collector-windows.yaml.tmpl fiach-collector-windows-amd64.exe "$out"
}

# Fixed strings, never read from the environment: a namespace that a caller
# could set would let a signature for one purpose pass for another.
readonly CVE_NAMESPACE="fiach-cve@oit-cyber"
readonly RELEASE_NAMESPACE="fiach-release@oit-cyber"

# abs_dir DIR: absolute path of an existing folder, so a later cd cannot break it.
abs_dir() {
	[ -d "$1" ] || die "not a folder: $1"
	(cd -- "$1" && pwd -P) || die "cannot enter $1"
}

# list_kit_files KITDIR: every file of the kit by relative path, sorted, except
# SHA256SUMS and its signature. write_sums and sign_kit use the same list.
list_kit_files() {
	local files
	files="$(cd -- "$1" && find . -type f ! -path ./SHA256SUMS ! -path ./SHA256SUMS.sig | sed 's#^\./##' | LC_ALL=C sort)" ||
		die "could not list the files of $1"
	[ -n "$files" ] || die "no file in $1"
	printf '%s\n' "$files"
}

# write_sums KITDIR: SHA256SUMS lists every file of the kit (list_kit_files).
# build_kit and sign_kit share it, so the second list differs from the first
# only by the files that sign_kit adds.
write_sums() {
	local kit="$1" files
	files="$(list_kit_files "$kit")" || exit 1
	# "--" so that a file name that starts with "-" is no option.
	(cd -- "$kit" && printf '%s\n' "$files" | xargs -d '\n' sha256sum -- >SHA256SUMS) || die "could not write SHA256SUMS in $kit"
}

# check_cvelist_dir: CVELIST_DIR must be the top of a git checkout with no
# change at all, so that the commit and its date describe the bytes that the
# bundle reads. Plain "git status --porcelain" hides ignored files, files that
# git is told to skip (skip-worktree, assume-unchanged) and, under a user
# setting, untracked files. Each of these is asked for here. It prints the
# physical path of the checkout.
check_cvelist_dir() {
	local dir top status flags hidden
	[ -n "${CVELIST_DIR:-}" ] || die "set CVELIST_DIR to a clean cvelistV5 git checkout"
	[ -d "$CVELIST_DIR" ] || die "CVELIST_DIR is not a folder"
	dir="$(cd -- "$CVELIST_DIR" && pwd -P)" || die "cannot enter CVELIST_DIR"
	top="$(git -C "$dir" rev-parse --show-toplevel 2>/dev/null)" || die "CVELIST_DIR is not a git checkout"
	[ "$(cd -- "$top" && pwd -P)" = "$dir" ] || die "CVELIST_DIR is not the top of a git checkout"
	# submodule.<name>.ignore=all and core.fileMode=false hide a changed
	# submodule and a mode change, so both are set here.
	status="$(git -C "$dir" -c status.showUntrackedFiles=all -c core.fileMode=true status --porcelain \
		--ignored=matching --untracked-files=all --ignore-submodules=none)" ||
		die "git status failed in CVELIST_DIR"
	[ -z "$status" ] || die "CVELIST_DIR has local changes or untracked files"
	# Captured in its own step: in a pipeline, a failed git and a grep with no
	# match would pass as "no hidden files".
	flags="$(git -C "$dir" ls-files -v)" || die "git ls-files failed in CVELIST_DIR"
	hidden="$(grep -E '^[a-zS]' <<<"$flags")" || [ "$?" -eq 1 ] || die "grep failed on the git ls-files output"
	[ -z "$hidden" ] || die "CVELIST_DIR has files marked assume-unchanged or skip-worktree"
	echo "$dir"
}

# build_cve KITDIR: write cve/cve.jsonl.gz and cve/aliases.csv from the
# cvelistV5 checkout CVELIST_DIR (see check_cvelist_dir).
build_cve() {
	local kit dir commit date
	dir="$(check_cvelist_dir)" || exit 1
	kit="$(abs_dir "$1")" || exit 1
	commit="$(git -C "$dir" rev-parse HEAD)" || die "git rev-parse failed in CVELIST_DIR"
	date="$(TZ=UTC git -C "$dir" log -1 --format=%cd --date=format-local:%Y-%m-%dT%H:%M:%SZ)" || die "git log failed in CVELIST_DIR"
	[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || die "the cvelistV5 commit is not 40 lowercase hex characters"
	[[ "$date" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]] || die "the cvelistV5 commit date is not RFC 3339 UTC"
	mkdir -p -- "$kit/cve"
	(cd -- "$ROOT" && GOTOOLCHAIN=local GOPROXY=off go run -mod=vendor ./cmd/fiach cve build \
		-cvelist "$dir" -out "$kit/cve/cve.jsonl.gz" -commit "$commit" -date "$date") || die "fiach cve build failed"
	cp -- "$ROOT/packaging/cve-aliases.csv" "$kit/cve/aliases.csv"
}

# sums_paths SUMSFILE: the path of each line, from column 67 (64 hex, 2 spaces).
sums_paths() { cut -c67- "$1"; }

# sign_kit KITDIR KEYFILE: check the key first, then check that the kit is the
# kit that build_kit wrote: every file equals its line in SHA256SUMS, and no
# file is missing from it or added to the folder. Then sign the CVE bundle in
# its own namespace, list that signature in SHA256SUMS, and sign SHA256SUMS in
# the release namespace. The new SHA256SUMS differs from the old one only by
# the line for the bundle signature. Neither signature replaces an earlier one.
sign_kit() {
	local kit key="$2" old keep
	verify_sign_key "$key"
	kit="$(abs_dir "$1")" || exit 1
	[ -f "$kit/cve/cve.jsonl.gz" ] || die "no CVE bundle in $kit"
	[ -f "$kit/cve/aliases.csv" ] || die "no cve/aliases.csv in $kit"
	[ -f "$kit/SHA256SUMS" ] || die "no SHA256SUMS in $kit: build the kit first"
	[ ! -e "$kit/cve/cve.jsonl.gz.sig" ] || die "$kit/cve/cve.jsonl.gz.sig exists: remove it first"
	[ ! -e "$kit/SHA256SUMS.sig" ] || die "$kit/SHA256SUMS.sig exists: remove it first"
	(cd -- "$kit" && sha256sum -c --strict --quiet SHA256SUMS >/dev/null 2>&1) ||
		die "a file of the kit differs from SHA256SUMS: build the kit again"
	[ "$(list_kit_files "$kit")" = "$(sums_paths "$kit/SHA256SUMS")" ] ||
		die "the files of the kit differ from the list in SHA256SUMS: build the kit again"
	old="$(cat -- "$kit/SHA256SUMS")"
	# A copy outside the kit, so that a refused sign restores the old file byte
	# for byte. Inside the kit, write_sums would list the copy.
	keep="$(mktemp)" || die "could not make a work file"
	WORK_DIRS+=("$keep")
	cp -- "$kit/SHA256SUMS" "$keep" || die "could not keep the old SHA256SUMS"
	ssh-keygen -Y sign -f "$key" -n "$CVE_NAMESPACE" "$kit/cve/cve.jsonl.gz" || die "signing the CVE bundle failed"
	write_sums "$kit"
	if [ "$(grep -v ' cve/cve.jsonl.gz.sig$' "$kit/SHA256SUMS")" != "$old" ] ||
		[ "$(grep -c ' cve/cve.jsonl.gz.sig$' "$kit/SHA256SUMS")" -ne 1 ]; then
		rm -f -- "$kit/cve/cve.jsonl.gz.sig"
		cp -- "$keep" "$kit/SHA256SUMS" || echo "release: could not restore the old SHA256SUMS" >&2
		die "the new SHA256SUMS differs from the old one by more than the bundle signature"
	fi
	rm -f -- "$keep"
	ssh-keygen -Y sign -f "$key" -n "$RELEASE_NAMESPACE" "$kit/SHA256SUMS" || die "signing SHA256SUMS failed"
}

build_kit() {
	[[ "${VERSION:-}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.]+)?$ ]] || die "set VERSION to a tag such as v1.2.3"
	[ -n "${RULES:-}" ] || die "set RULES to the YARA rule file"
	RULES="$(abs_file "$RULES")"
	cd "$ROOT"
	check_release_key "$RELEASE_PUB"
	[ -z "$(git status --porcelain)" ] || die "the work tree is not clean"
	[ "$(git rev-parse --verify "refs/tags/$VERSION^{commit}" 2>/dev/null)" = "$(git rev-parse HEAD)" ] ||
		die "$VERSION is not a tag at HEAD"
	# Before the kit folder and the long build, so a bad checkout costs no time.
	check_cvelist_dir >/dev/null || exit 1

	local kit="$ROOT/dist/fiach-kit-$VERSION"
	[ ! -e "$kit" ] || die "$kit exists: remove it first"
	mkdir -p "$kit/bin" "$kit/collectors" "$kit/artifacts" "$kit/rules"
	build_bins "$kit/bin"
	build_collectors "$kit/collectors"
	cp artifacts/Custom.Fiach.*.yaml "$kit/artifacts/"
	cp "$RULES" "$kit/rules/rules.yar"
	cp packaging/README.txt "$kit/README.txt"
	build_cve "$kit"
	write_sums "$kit"
	echo "Kit: $kit"
}

# Run a mode only when executed, not when sourced (release-test.sh sources it).
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
	setup_traps
	case "${1:-}" in
	"") build_kit ;;
	bins) [ -n "${2:-}" ] || die "usage: release.sh bins OUTDIR"; build_bins "$2" ;;
	collectors) [ -n "${2:-}" ] || die "usage: release.sh collectors OUTDIR"; build_collectors "$2" ;;
	check-go) check_go_version ;;
	compare-kit) [ -n "${2:-}" ] && [ -n "${3:-}" ] || die "usage: release.sh compare-kit BINDIR SUMS"; compare_with_kit "$2" "$3" ;;
	sign-key) [ -n "${2:-}" ] || die "usage: release.sh sign-key KEYFILE"; verify_sign_key "$2" ;;
	sign-kit) [ -n "${2:-}" ] && [ -n "${3:-}" ] || die "usage: release.sh sign-kit KITDIR KEYFILE"; sign_kit "$2" "$3" ;;
	*) die "unknown mode: $1" ;;
	esac
fi
