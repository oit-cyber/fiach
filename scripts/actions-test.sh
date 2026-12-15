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
cleanup() { rm -rf -- "$T"; }
trap cleanup EXIT
fails=0
fail() { echo "FAIL: $*" >&2; fails=$((fails + 1)); }
pass() { echo "ok: $*"; }

# vr_query VQL...: run statements with no network and print the JSON rows.
vr_query() { unshare -rn "$VR" query --format json "$@" 2>/dev/null; }

# vr_collect ARTIFACT NAME=VALUE...: collect one action artifact and print
# "acted=<true|false> detail=<rule,...>" from its final row. The exit status
# of Velociraptor says nothing about the action, so only the row counts.
#
# The run has no network, its own PID namespace (pslist and pskill see only
# the processes of the case) and a private tmpfs over /var/lib, so the
# quarantine folder is the namespace's own. It collects into a zip, because
# upload() gives no hash without an output. If BEFORE is set, that command
# runs in the namespace before the collection. If AFTER is set, that command
# runs in the same namespace after the collection, with its output in
# $T/after.txt, so a case can check the files before the namespace ends.
vr_collect() {
	local art=$1 a
	shift
	local args=()
	for a in "$@"; do args+=(--args "$a"); done
	rm -f -- "$T/out.zip" "$T/after.txt"
	rm -f -- "$T/subst"
	BEFORE="${BEFORE:-}" AFTER="${AFTER:-}" AFTER_OUT="$T/after.txt" SUBST="$T/subst" \
		unshare -rmnpf --mount-proc bash -c '
		mount -t tmpfs tmpfs /var/lib || exit 9
		if [[ -n $BEFORE ]]; then eval "$BEFORE" >/dev/null 2>&1 || exit 8; fi
		# BEFORE can write KEY=VALUE lines to $SUBST: each @KEY@ in an
		# argument becomes VALUE, for values known only inside the namespace.
		args=("$@")
		if [[ -f $SUBST ]]; then
			while IFS="=" read -r k v; do args=("${args[@]//@$k@/$v}"); done <"$SUBST"
		fi
		"${args[@]}" >/dev/null 2>&1
		if [[ -n $AFTER ]]; then eval "$AFTER" >"$AFTER_OUT" 2>&1; fi
	' _ "$VR" --definitions "$ROOT/actions" artifacts collect "$art" --output "$T/out.zip" "${args[@]}" || true
	python3 -I -c '
import json, sys, zipfile
try:
    lines = zipfile.ZipFile(sys.argv[1]).read("results/%s.json" % sys.argv[2]).decode().splitlines()
except Exception:
    print("acted=none detail=no-result"); sys.exit()
rows = [json.loads(l) for l in lines if l.strip()]
if not rows:
    print("acted=none detail=no-row"); sys.exit()
r = rows[-1]
print("acted=%s detail=%s" % (str(r.get("acted")).lower(), ",".join(r.get("detail") or [])))
' "$T/out.zip" "$art" 2>/dev/null || echo "acted=none detail=unreadable"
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

# expect NAME GOT WANT: compare a vr_collect line with the wanted one.
expect() {
	if [[ $2 == "$3" ]]; then pass "$1"; else fail "$1: got '$2', want '$3'"; fi
}

# --- Custom.Fiach.Kill
# Each case runs in its own PID namespace. kill_prep starts a target and a
# bystander that start in the same second, so a kill that matches on the
# start time alone would take the bystander too.
start_of() {
	"$VR" query --format jsonl "SELECT CreateTime FROM pslist(pid=$1)" 2>/dev/null |
		python3 -I -c 'import json,sys; print(json.loads(sys.stdin.readline())["CreateTime"])'
}
kill_prep() { # MODE(live|exited) SHIFT_SECONDS
	local t b ts bs i
	for i in 1 2 3 4 5; do
		sleep 300 >/dev/null 2>&1 &
		t=$!
		sleep 300 >/dev/null 2>&1 &
		b=$!
		ts="$(start_of "$t")" bs="$(start_of "$b")"
		if [[ -n $ts && $ts == "$bs" ]]; then break; fi
		kill "$t" "$b"
	done
	if [[ $1 == exited ]]; then kill "$t"; wait "$t" 2>/dev/null; fi
	if [[ $2 != 0 ]]; then ts="$(date -u -d "$ts $2 seconds" +%Y-%m-%dT%H:%M:%SZ)"; fi
	printf 'PID=%s\nSTART=%s\n' "$t" "$ts" >"$SUBST"
	printf '%s %s\n' "$t" "$b" >"$T/kill.pids"
}
# running PID: the process exists and is not a zombie (a killed child of
# the namespace's shell stays a zombie until it is reaped).
running() {
	local st
	st="$(awk '{print $3}' "/proc/$1/stat" 2>/dev/null)"
	[[ -n $st && $st != Z ]]
}
export -f start_of kill_prep running
export VR T
kill_after='read -r t b <"$T/kill.pids"
	running "$t" && echo -n "target=alive " || echo -n "target=gone "
	running "$b" && echo -n "bystander=alive" || echo -n "bystander=gone"'

kill_case() { # NAME WANT_ROW WANT_AFTER HOSTID NOTAFTER MODE SHIFT [PID]
	local out
	mapfile -t common < <(host_args "$4" "$5")
	out="$(BEFORE="kill_prep $6 $7" AFTER="$kill_after" vr_collect Custom.Fiach.Kill "${common[@]}" "PID=${8:-@PID@}" "ProcessStart=@START@")"
	expect "kill: $1" "$out $(cat "$T/after.txt" 2>/dev/null)" "$2 $3"
}

kill_case "right PID and start time kills" "acted=true detail=" "target=gone bystander=alive" "" "" live 0
kill_case "start time one second off kills nothing" "acted=false detail=no-matching-process" "target=alive bystander=alive" "" "" live 1
kill_case "wrong HostID kills nothing" "acted=false detail=wrong-host" "target=alive bystander=alive" "00000000-0000-0000-0000-000000000000" "" live 0
kill_case "NotAfter in the past kills nothing" "acted=false detail=deadline-passed" "target=alive bystander=alive" "" "2000-01-01T00:00:00Z" live 0
kill_case "NotAfter not a time kills nothing" "acted=false detail=deadline-passed" "target=alive bystander=alive" "" "bad" live 0
# pslist(pid=N) lists every process when no process has PID N.
kill_case "an exited target kills nothing" "acted=false detail=no-matching-process" "target=gone bystander=alive" "" "" exited 0
kill_case "a PID that is not a number kills nothing" "acted=false detail=bad-pid" "target=alive bystander=alive" "" "" live 0 abc

# --- Custom.Fiach.Quarantine
Q=/var/lib/fiach/quarantine
quarantine_case() { # NAME WANT_ROW WANT_AFTER HOSTID SHA_OVERRIDE PREP [LINK]
	local name=$1 want_row=$2 want_after=$3 f sha out
	f="$T/sample-$RANDOM.bin"
	printf 'fiach quarantine test %s\n' "$name" >"$f"
	sha="$(sha256sum "$f" | cut -d' ' -f1)"
	mapfile -t common < <(host_args "$4" "")
	# LINK sym or hard: Path is a link to the sample, which must stay.
	local path=$f
	case "${7:-}" in
	sym) path="$f.sym"; ln -s "$f" "$path" ;;
	hard) path="$f.hard"; ln "$f" "$path" ;;
	esac
	local given=${5:-$sha}
	if [[ $given == UPPER ]]; then given=${sha^^}; fi
	# The AFTER line: is the original still there, and the destination's mode
	# and hash, and the folder's mode. PREP runs before the collection.
	out="$(BEFORE="$6" AFTER="
		[[ -e $f ]] && echo -n 'orig=yes ' || echo -n 'orig=no '
		d=$Q/$sha.quarantine
		if [[ -e \$d ]]; then echo -n \"dest=\$(stat -c %a \$d) \"; sha256sum \$d | cut -c1-8 | tr -d '\\n'; echo -n ' '; else echo -n 'dest=none '; fi
		[[ -d $Q ]] && echo -n \"dir=\$(stat -c %a $Q)\" || echo -n 'dir=none'
	" vr_collect Custom.Fiach.Quarantine "${common[@]}" "Path=$path" "FileSHA256=$given")"
	local after
	after="$(cat "$T/after.txt" 2>/dev/null)"
	after="${after//${sha:0:8}/samehash}"
	expect "quarantine: $name" "$out $after" "$want_row $want_after"
}
# PREP for the case where the folder already exists with weak rights.
weak_dir="mkdir -p $Q && chmod 755 $Q"

quarantine_case "right hash quarantines" "acted=true detail=" "orig=no dest=600 samehash dir=700" "" "" ""
quarantine_case "wrong hash moves nothing" "acted=false detail=file-hash-differs" "orig=yes dest=none dir=none" "" "$(printf 'a%.0s' {1..64})" ""
quarantine_case "upper-case hash moves nothing" "acted=false detail=bad-sha256" "orig=yes dest=none dir=none" "" "UPPER" ""
quarantine_case "a hash with ../ moves nothing" "acted=false detail=bad-sha256" "orig=yes dest=none dir=none" "" "../../../../tmp/x" ""
quarantine_case "wrong HostID moves nothing" "acted=false detail=wrong-host" "orig=yes dest=none dir=none" "00000000-0000-0000-0000-000000000000" "" ""
# hash(), upload() and copy() follow a symlink; rm() removes the link only.
quarantine_case "a symlink Path moves nothing" "acted=false detail=not-a-regular-file" "orig=yes dest=none dir=none" "" "" "" sym
quarantine_case "a hard-linked file moves nothing" "acted=false detail=file-has-links" "orig=yes dest=none dir=none" "" "" "" hard
quarantine_case "a folder with weak rights moves nothing" "acted=false detail=folder-not-private" "orig=yes dest=none dir=755" "" "" "$weak_dir"

# --- Custom.Fiach.Isolate
# A nested namespace joined by a veth pair holds a listener at 10.9.9.2:9.
# The probe dials it and a loopback listener. Without a live peer a blocked
# dial and an open one look the same, so the wrong-host case, which acts on
# nothing, is the positive control: its peer must connect.
cat >"$T/listen.py" <<'PY'
import socket
l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
l.bind(("10.9.9.2", 9)); l.listen(8)
while True:
    c, _ = l.accept(); c.close()
PY
cat >"$T/probe.py" <<'PY'
import socket, threading
def dial(addr, port):
    s = socket.socket(); s.settimeout(2)
    try:
        s.connect((addr, port)); return "connected"
    except OSError:
        return "blocked"
    finally:
        s.close()
l = socket.socket(); l.bind(("127.0.0.1", 0)); l.listen(1)
threading.Thread(target=l.accept, daemon=True).start()
print("loopback=%s peer=%s" % (dial("127.0.0.1", l.getsockname()[1]), dial("10.9.9.2", 9)), end="")
PY
peer_up="ip link set lo up
	unshare -n sleep 120 & echo \$! >$T/peer.pid; sleep 0.3
	ip link add v0 type veth peer name v1 && ip link set v1 netns \$(cat $T/peer.pid)
	ip addr add 10.9.9.1/24 dev v0 && ip link set v0 up
	nsenter -t \$(cat $T/peer.pid) -n sh -c 'ip link set lo up; ip addr add 10.9.9.2/24 dev v1; ip link set v1 up; exec python3 -I $T/listen.py' &
	sleep 0.5"
peer_probe="python3 -I $T/probe.py; kill \$(cat $T/peer.pid)"

isolate_case() { # NAME WANT_ROW WANT_AFTER HOSTID NFTPATH [PREP]
	local name=$1 out after extra=()
	mapfile -t common < <(host_args "$4" "")
	if [[ -n $5 ]]; then extra=("NftPath=$5"); fi
	out="$(BEFORE="$peer_up
	${6:-}" AFTER="$peer_probe" vr_collect Custom.Fiach.Isolate "${common[@]}" "${extra[@]}")"
	after="$(cat "$T/after.txt" 2>/dev/null)"
	expect "isolate: $name" "$out $after" "$2 $3"
}

isolate_case "wrong HostID isolates nothing (positive control)" "acted=false detail=wrong-host" "loopback=connected peer=connected" "00000000-0000-0000-0000-000000000000" ""
isolate_case "right host isolates" "acted=true detail=" "loopback=connected peer=blocked" "" ""
# A table of the same name that exists before the run, with the right
# policies but a rule that accepts everything: the artifact must replace it.
planted="nft 'add table inet fiach_isolate; add chain inet fiach_isolate input { type filter hook input priority 0; policy drop; }; add chain inet fiach_isolate output { type filter hook output priority 0; policy drop; }; add chain inet fiach_isolate forward { type filter hook forward priority 0; policy drop; }; add rule inet fiach_isolate input accept; add rule inet fiach_isolate output accept'"
isolate_case "a planted table of the same name is replaced" "acted=true detail=" "loopback=connected peer=blocked" "" "" "$planted"
# An nft that exits 0 and does nothing: only the readback can see it.
printf '#!/bin/sh\nexit 0\n' >"$T/fake-nft"
chmod +x "$T/fake-nft"
isolate_case "an nft that does nothing is not live" "acted=false detail=isolation-not-live" "loopback=connected peer=connected" "" "$T/fake-nft"
isolate_case "no nft isolates nothing" "acted=false detail=nft-missing" "loopback=connected peer=connected" "" "/nonexistent/nft"

if ((fails > 0)); then
	echo "actions-test: $fails failed" >&2
	exit 1
fi
echo "actions-test: PASS"
