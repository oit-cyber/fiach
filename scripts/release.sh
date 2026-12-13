#!/usr/bin/env bash
# Builds the Fiach release kit. Modes:
#   release.sh                  full kit into dist/ (needs VERSION, RULES, VR_CACHE)
#   release.sh bins OUTDIR      the three Fiach binaries only (used by release-check)
#   release.sh collectors OUTDIR  the two collectors only (needs RULES, VR_CACHE)
# The build makes no network call: GOPROXY=off, GOTOOLCHAIN=local, and the
# collectors take their base binaries from VR_CACHE.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VR_VERSION="v0.77.4"
VR_BUILDER="velociraptor-${VR_VERSION}-linux-amd64"

die() { echo "release: $*" >&2; exit 1; }

# Absolute path of an existing file, so a later cd cannot break it.
abs_file() {
	[ -f "$1" ] || die "not a file: $1"
	echo "$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
}

# check_vr_binary NAME: the file in VR_CACHE must match the pinned SHA-256.
check_vr_binary() {
	local name="$1" want got
	[ -f "$VR_CACHE/$name" ] || die "missing in VR_CACHE: $name"
	want="$(awk -v n="$name" '$2 == n { print $1 }' "$ROOT/packaging/velociraptor.sha256")"
	[ -n "$want" ] || die "no pinned SHA-256 for $name"
	got="$(sha256sum "$VR_CACHE/$name" | cut -d' ' -f1)"
	[ "$got" = "$want" ] || die "SHA-256 of $name differs from packaging/velociraptor.sha256"
}

build_bins() {
	local out="$1"
	mkdir -p "$out"
	export CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off GOFLAGS=-mod=readonly
	local target goos goarch name
	for target in linux/amd64/fiach-linux-amd64 windows/amd64/fiach-windows-amd64.exe darwin/arm64/fiach-darwin-arm64; do
		goos="${target%%/*}"
		goarch="$(echo "$target" | cut -d/ -f2)"
		name="${target##*/}"
		(cd "$ROOT" && GOOS="$goos" GOARCH="$goarch" go build -trimpath -buildvcs=true \
			-ldflags "-s -w -buildid=" -o "$out/$name" ./cmd/fiach)
	done
}

# build_collector OS TOOL BASE TEMPLATE OUTNAME OUTDIR
# Velociraptor repacks BASE (a file in VR_CACHE) into a collector. The tool
# upload and the build share one private datastore in a fresh folder.
build_collector() {
	local os="$1" tool="$2" base="$3" tmpl="$4" outname="$5" outdir="$6"
	local work vr cfg ds spec built
	work="$(mktemp -d)"
	vr="$VR_CACHE/$VR_BUILDER"
	cfg="$work/cfg.yaml"
	ds="$work/ds"
	spec="$work/spec.yaml"
	mkdir "$ds"

	"$vr" config generate >"$cfg" 2>"$work/config.log" || { cat "$work/config.log" >&2; rm -rf "$work"; die "config generate failed ($os)"; }
	sed -i -e "s#^  location: .*#  location: $ds#" -e "s#^  filestore_directory: .*#  filestore_directory: $ds#" "$cfg"
	grep -q "^  location: $ds\$" "$cfg" || { rm -rf "$work"; die "could not set the datastore location ($os)"; }

	# The rule text goes under "Rules: |", indented by five spaces.
	awk 'FNR == NR { r[++n] = $0; next } /^@@RULES@@$/ { for (i = 1; i <= n; i++) print "     " r[i]; next } { print }' \
		"$RULES" "$ROOT/packaging/$tmpl" >"$spec"

	if ! "$vr" -c "$cfg" tools upload --name "$tool" "$VR_CACHE/$base" >"$work/upload.log" 2>&1; then
		cat "$work/upload.log" >&2; rm -rf "$work"; die "tools upload failed ($os)"
	fi
	if ! "$vr" -c "$cfg" --definitions "$ROOT/artifacts" collector --datastore "$ds" "$spec" >"$work/collector.log" 2>&1; then
		cat "$work/collector.log" >&2; rm -rf "$work"; die "collector build failed ($os)"
	fi
	# Velociraptor exits 0 on some failures, so check that the file exists.
	built="$ds/Collector_$base"
	[ -s "$built" ] || { cat "$work/collector.log" >&2; rm -rf "$work"; die "no collector written ($os)"; }
	mkdir -p "$outdir"
	cp "$built" "$outdir/$outname"
	chmod 0755 "$outdir/$outname"
	rm -rf "$work"
}

build_collectors() {
	local out="$1"
	[ -n "${VR_CACHE:-}" ] || die "set VR_CACHE to the Velociraptor cache folder"
	[ -d "$VR_CACHE" ] || die "VR_CACHE is not a folder: $VR_CACHE"
	[ -n "${RULES:-}" ] || die "set RULES to the YARA rule file"
	RULES="$(abs_file "$RULES")"
	# A first line that starts with a space would change the YAML indent.
	case "$(head -n 1 "$RULES")" in
	[[:space:]]*) die "the first line of RULES must not start with a space or tab" ;;
	esac
	local f
	for f in "$VR_BUILDER" "$VR_BUILDER-musl" "velociraptor-${VR_VERSION}-windows-amd64.exe"; do
		check_vr_binary "$f"
	done
	build_collector Linux VelociraptorLinux "$VR_BUILDER-musl" collector-linux.yaml.tmpl fiach-collector-linux-amd64 "$out"
	build_collector Windows VelociraptorWindows "velociraptor-${VR_VERSION}-windows-amd64.exe" collector-windows.yaml.tmpl fiach-collector-windows-amd64.exe "$out"
}

build_kit() {
	[[ "${VERSION:-}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.]+)?$ ]] || die "set VERSION to a tag such as v1.2.3"
	[ -n "${RULES:-}" ] || die "set RULES to the YARA rule file"
	RULES="$(abs_file "$RULES")"
	cd "$ROOT"
	[ -z "$(git status --porcelain)" ] || die "the work tree is not clean"
	[ "$(git rev-parse --verify "refs/tags/$VERSION^{commit}" 2>/dev/null)" = "$(git rev-parse HEAD)" ] ||
		die "$VERSION is not a tag at HEAD"

	local kit="$ROOT/dist/fiach-kit-$VERSION"
	[ ! -e "$kit" ] || die "$kit exists: remove it first"
	mkdir -p "$kit/bin" "$kit/collectors" "$kit/artifacts" "$kit/rules"
	build_bins "$kit/bin"
	build_collectors "$kit/collectors"
	cp artifacts/Custom.Fiach.YaraHits.yaml "$kit/artifacts/"
	cp "$RULES" "$kit/rules/rules.yar"
	cp packaging/README.txt "$kit/README.txt"
	# Relative paths, sorted, and not SHA256SUMS itself.
	local files
	files="$(cd "$kit" && find . -type f | sed 's#^\./##' | LC_ALL=C sort)"
	(cd "$kit" && printf '%s\n' "$files" | xargs -d '\n' sha256sum >SHA256SUMS)
	echo "Kit: $kit"
}

case "${1:-}" in
"") build_kit ;;
bins) [ -n "${2:-}" ] || die "usage: release.sh bins OUTDIR"; build_bins "$2" ;;
collectors) [ -n "${2:-}" ] || die "usage: release.sh collectors OUTDIR"; build_collectors "$2" ;;
*) die "unknown mode: $1" ;;
esac
