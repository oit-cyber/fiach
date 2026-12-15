#!/usr/bin/env bash
# Runs each action artifact in actions/ with the real pinned Velociraptor
# binary, on targets this script makes itself, and checks the final row and
# the host state. Every run is in a user namespace (unshare -r), so no run
# needs root and none can change this machine's network or /var/lib.
#
# Needs VR_CACHE, the folder with the pinned binaries (see scripts/release.sh).
# Not in make check: CI has no Velociraptor binary. Run it with
# "make actions-test" before a change to actions/ merges.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VR_NAME="velociraptor-v0.77.4-linux-amd64"
if [[ -z ${VR_CACHE:-} ]]; then
	echo "actions-test: set VR_CACHE to the folder that holds $VR_NAME (see scripts/release.sh)" >&2
	exit 2
fi
VR="$VR_CACHE/$VR_NAME"
want="$(awk -v n="$VR_NAME" '$2 == n {print $1}' "$ROOT/packaging/velociraptor.sha256")"
got="$(sha256sum "$VR" | cut -d' ' -f1)"
if [[ -z $want || $got != "$want" ]]; then
	echo "actions-test: $VR_NAME differs from packaging/velociraptor.sha256" >&2
	exit 1
fi

T="$(mktemp -d)"
PIDS=()
cleanup() {
	local p
	for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
	rm -rf -- "$T"
}
trap cleanup EXIT
fails=0
fail() { echo "FAIL: $*" >&2; fails=$((fails + 1)); }
pass() { echo "ok: $*"; }

# vr_query VQL...: run statements with no network and print the JSON rows.
vr_query() { unshare -rn "$VR" query --format json "$@" 2>/dev/null; }

# vr_collect ARTIFACT NAME=VALUE...: collect one action artifact with no
# network and print "acted=<true|false> detail=<rule,...>" from its final
# row. The exit status of Velociraptor says nothing about the action.
vr_collect() {
	local art=$1 a
	shift
	local args=()
	for a in "$@"; do args+=(--args "$a"); done
	unshare -rn "$VR" --definitions "$ROOT/actions" artifacts collect "$art" --format json "${args[@]}" \
		>"$T/collect.json" 2>"$T/collect.err" || true
	python3 -I -c '
import json, sys
rows = json.load(open(sys.argv[1]))
if not rows:
    print("acted=none detail=no-row"); sys.exit()
r = rows[-1]
print("acted=%s detail=%s" % (str(r.get("acted")).lower(), ",".join(r.get("detail") or [])))
' "$T/collect.json" 2>/dev/null || echo "acted=none detail=unreadable"
}

# host_args [HOSTID [NOTAFTER]]: the common parameters for this host. An
# argument replaces this host's value, so a case can give a wrong one.
host_args() {
	local id name
	id="$(vr_query "SELECT HostID FROM info()" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)[0]["HostID"])')"
	name="$(vr_query "SELECT Hostname FROM info()" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)[0]["Hostname"])')"
	echo "HostID=${1:-$id}"
	echo "Hostname=$name"
	echo "NotAfter=${2:-$(date -u -d '+1 hour' +%Y-%m-%dT%H:%M:%SZ)}"
}

# start_target: start a process to kill. Sets TARGET_PID, and TARGET_START to
# the start time as pslist reports it. It runs in this shell, not in a $(...)
# subshell: a background sleep there would hold the pipe open for 300 s.
start_target() {
	sleep 300 >/dev/null 2>&1 &
	TARGET_PID=$!
	disown "$TARGET_PID"
	PIDS+=("$TARGET_PID")
	TARGET_START="$(vr_query "SELECT CreateTime FROM pslist(pid=$TARGET_PID)" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)[0]["CreateTime"])')"
}

alive() { kill -0 "$1" 2>/dev/null; }

# expect NAME GOT WANT: compare a vr_collect line with the wanted one.
expect() {
	if [[ $2 == "$3" ]]; then pass "$1"; else fail "$1: got '$2', want '$3'"; fi
}

# --- Custom.Fiach.Kill
kill_case() { # NAME WANT_ACTED WANT_ALIVE HOSTID NOTAFTER START_SHIFT
	local name=$1 want_acted=$2 want_alive=$3 pid start out
	start_target
	pid=$TARGET_PID start=$TARGET_START
	if [[ $6 != 0 ]]; then
		start="$(date -u -d "$start $6 seconds" +%Y-%m-%dT%H:%M:%SZ)"
	fi
	mapfile -t common < <(host_args "$4" "$5")
	out="$(vr_collect Custom.Fiach.Kill "${common[@]}" "PID=$pid" "ProcessStart=$start")"
	local is_alive=no
	sleep 0.3
	if alive "$pid"; then is_alive=yes; fi
	expect "kill: $name" "${out%% *} alive=$is_alive" "acted=$want_acted alive=$want_alive"
}

kill_case "right PID and start time kills" true no "" "" 0
kill_case "start time one second off kills nothing" false yes "" "" 1
kill_case "wrong HostID kills nothing" false yes "00000000-0000-0000-0000-000000000000" "" 0
kill_case "NotAfter in the past kills nothing" false yes "" "2000-01-01T00:00:00Z" 0
kill_case "NotAfter not a time kills nothing" false yes "" "bad" 0

if ((fails > 0)); then
	echo "actions-test: $fails failed" >&2
	exit 1
fi
echo "actions-test: PASS"
