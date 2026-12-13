package graph

import (
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The embedded graphdb store links net/http through its metrics package. These
// tests prove that a load and all five queries need no network: they run in a
// network namespace with no interface (unshare -rn), where every socket call
// fails.

const nonetChildEnv = "FIACH_NONET_CHILD"

// TestGraph_NoNetwork re-runs the two child tests under unshare -rn and checks
// that each one ran and passed. Linux only.
func TestGraph_NoNetwork(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the network namespace check runs on Linux only")
	}
	if out, err := exec.Command("unshare", "-rn", "true").CombinedOutput(); err != nil {
		t.Skipf("unshare -rn true failed, so no network namespace is available: %v: %s", err, strings.TrimSpace(string(out)))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	args := []string{"-rn", os.Args[0], "-test.v", "-test.count=1",
		"-test.run", `^(TestGraph_NoNetworkChild|TestGraph_NoNetworkChildCanSeeDialFail)$`}
	cmd := exec.CommandContext(ctx, "unshare", args...) //nolint:gosec // G204: os.Args[0] is this test binary.
	cmd.Env = append(os.Environ(), nonetChildEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the child failed: %v\n%s", err, out)
	}
	// A skipped child passes too, so each PASS line must be there.
	for _, want := range []string{"--- PASS: TestGraph_NoNetworkChild ", "--- PASS: TestGraph_NoNetworkChildCanSeeDialFail "} {
		if !bytes.Contains(out, []byte(want)) {
			t.Errorf("the child output has no %q:\n%s", want, out)
		}
	}
}

// TestGraph_NoNetworkChildCanSeeDialFail is the positive control. It runs in
// the namespace only. A dial to a documentation address fails, and so does a
// dial to a loopback listener: the loopback interface is down in a new
// namespace. If either succeeds, the namespace is not in effect, and the no-network result
// proves nothing.
func TestGraph_NoNetworkChildCanSeeDialFail(t *testing.T) {
	if os.Getenv(nonetChildEnv) == "" {
		t.Skip("runs as a child of TestGraph_NoNetwork")
	}
	conn, err := net.DialTimeout("tcp", "192.0.2.1:9", 2*time.Second)
	if err == nil {
		closeOrLog(t, conn)
		t.Fatal("a TCP dial to 192.0.2.1:9 succeeded: the namespace has a network")
	}
	// The loopback interface is down in a new namespace, so a dial to a
	// listener of this process fails too. Outside a namespace it succeeds, so
	// this also shows that the child really runs in one.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return // no loopback address at all: the namespace is in effect
	}
	defer func() {
		if err := ln.Close(); err != nil {
			t.Errorf("close listener: %v", err)
		}
	}()
	if conn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second); err == nil {
		closeOrLog(t, conn)
		t.Fatal("a TCP dial to a loopback listener succeeded: the namespace has a network")
	}
}

func closeOrLog(t *testing.T, c net.Conn) {
	t.Helper()
	if err := c.Close(); err != nil {
		t.Errorf("close connection: %v", err)
	}
}

// TestGraph_NoNetworkChild runs in the namespace only. It opens the encrypted
// store, loads a site and runs the five queries.
func TestGraph_NoNetworkChild(t *testing.T) {
	if os.Getenv(nonetChildEnv) == "" {
		t.Skip("runs as a child of TestGraph_NoNetwork")
	}
	site := newSite(t, invWS, invJump, invP1)
	site.collect("WS-ENG-1", wsEng1, map[string]string{artifactConnections: conn("192.0.2.10", "203.0.113.5", 3389), artifactLogons: logon("alice", sidAlice, 2, "")})
	site.collect("JUMP-1", jump1, map[string]string{artifactConnections: conn("203.0.113.5", "198.51.100.20", 502)})

	key := [32]byte{1}
	s, err := Open(t.TempDir(), key, "cust-a")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() {
		if err := s.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()
	if _, err := s.Load(site.input(site.refs...)); err != nil {
		t.Fatalf("Load: %v", err)
	}
	for name, q := range map[string]func(Limits) (Result, error){
		"ReachOT": s.ReachOT, "Blast": s.Blast, "CredentialBridge": s.CredentialBridge,
		"UndeclaredConduits": s.UndeclaredConduits, "VulnerableSteppingStones": s.VulnerableSteppingStones,
	} {
		res, err := q(DefaultLimits)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		// An empty result would pass an engine that did nothing.
		if len(res.Coverage) == 0 {
			t.Errorf("%s: empty coverage, the query read nothing", name)
		}
	}
}
