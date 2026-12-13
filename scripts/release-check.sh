#!/usr/bin/env bash
# Checks a tag: two builds in two folders give equal Fiach binaries, equal to
# the binaries in dist/fiach-kit-VERSION/SHA256SUMS, and the
# collector build runs with no network (unshare -rn). It never skips in silence.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
die() { echo "release-check: $*" >&2; exit 1; }

cd "$ROOT"
VERSION="${VERSION:-$(git describe --exact-match --tags HEAD 2>/dev/null || true)}"
[ -n "$VERSION" ] || die "set VERSION, or put a tag at HEAD"
git rev-parse --verify "refs/tags/$VERSION^{commit}" >/dev/null 2>&1 || die "no such tag: $VERSION"
[ -n "${RULES:-}" ] || die "set RULES to the YARA rule file"
[ -f "$RULES" ] || die "RULES is not a file: $RULES"
RULES="$(cd "$(dirname "$RULES")" && pwd)/$(basename "$RULES")"
[ -n "${VR_CACHE:-}" ] || die "set VR_CACHE to the Velociraptor cache folder"
export RULES VR_CACHE

# The shipped kit is the artefact under test: refuse early when it is missing.
SUMS="$ROOT/dist/fiach-kit-$VERSION/SHA256SUMS"
[ -f "$SUMS" ] || die "no shipped kit: $SUMS is missing (run make release first)"
./scripts/release.sh check-go

unshare -rn true 2>/dev/null || die "unshare -rn cannot start (no user namespaces), so the no-network check cannot run"

dirs=()
cleanup() {
	local d
	for d in "${dirs[@]}"; do
		git -C "$ROOT" worktree remove --force "$d/src" 2>/dev/null || true
		rm -rf "$d"
	done
	git -C "$ROOT" worktree prune
}
trap cleanup EXIT

for n in a b; do
	d="$(mktemp -d)"
	dirs+=("$d")
	git worktree add --detach "$d/src" "$VERSION" >/dev/null
	# A fresh build cache for each build, so the second build is not a cache hit.
	(cd "$d/src" && GOCACHE="$d/gocache" ./scripts/release.sh bins "$d/bin")
done

for f in fiach-linux-amd64 fiach-windows-amd64.exe fiach-darwin-arm64; do
	cmp "${dirs[0]}/bin/$f" "${dirs[1]}/bin/$f" || die "$f differs between two builds"
	echo "equal: $f $(sha256sum "${dirs[0]}/bin/$f" | cut -d' ' -f1)"
done
# Two equal builds prove nothing about the kit that ships: compare with it.
./scripts/release.sh compare-kit "${dirs[0]}/bin" "$SUMS"

(cd "${dirs[0]}/src" && unshare -rn ./scripts/release.sh collectors "${dirs[0]}/collectors") ||
	die "the collector build failed with no network"
for f in fiach-collector-linux-amd64 fiach-collector-windows-amd64.exe; do
	[ -s "${dirs[0]}/collectors/$f" ] || die "missing collector: $f"
done
echo "collectors built with no network"
echo "release-check: PASS for $VERSION"
