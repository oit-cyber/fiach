package actionlog

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)

func key(seed byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
}

func pub(k ed25519.PrivateKey) ed25519.PublicKey { return publicKey(k) }

func readFile(t testing.TB, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // a test temp file
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type payload struct {
	Action string `json:"action"`
	N      int    `json:"n"`
}

// writeLog appends n entries and returns the log path and the head.
func writeLog(t *testing.T, k ed25519.PrivateKey, n int) (string, Head) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "actions.jsonl")
	l, err := Open(path, k)
	if err != nil {
		t.Fatal(err)
	}
	var h Head
	for i := range n {
		kind := KindIntent
		if i%2 == 1 {
			kind = KindResult
		}
		if h, err = l.Append(kind, t0.Add(time.Duration(i)*time.Second), payload{"kill", i}); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return path, h
}

func lines(t *testing.T, path string) [][]byte {
	t.Helper()
	b := readFile(t, path)
	return bytes.SplitAfter(bytes.TrimSuffix(b, []byte("\n")), []byte("\n"))
}

func join(ls [][]byte) []byte {
	out := bytes.Join(ls, nil)
	if !bytes.HasSuffix(out, []byte("\n")) {
		out = append(out, '\n')
	}
	return out
}

func verify(b []byte, p ed25519.PublicKey, cp Head) (Head, error) {
	return Verify(bytes.NewReader(b), p, VerifyOptions{Checkpoint: cp})
}

// Positive control: a correct log verifies, and the head matches Append's.
func TestVerify_AcceptsCorrectLog(t *testing.T) {
	k := key(1)
	path, head := writeLog(t, k, 3)
	b := readFile(t, path)
	var seen []Entry
	got, err := Verify(bytes.NewReader(b), pub(k), VerifyOptions{Visit: func(e Entry) error {
		seen = append(seen, e)
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if got != head || got.Seq != 3 {
		t.Fatalf("head = %+v, Append said %+v", got, head)
	}
	if len(seen) != 3 || seen[0].Seq != 1 || seen[1].Kind != KindResult || !seen[2].Time.Equal(t0.Add(2*time.Second)) {
		t.Fatalf("visited = %+v", seen)
	}
	if seen[1].Prev != seen[0].Hash || seen[0].Prev != strings.Repeat("0", 64) {
		t.Fatal("entries are not chained")
	}
	if !bytes.Contains(seen[2].Payload, []byte(`"n":2`)) {
		t.Fatalf("payload = %s", seen[2].Payload)
	}
}

func TestOpen_ContinuesExistingLog(t *testing.T) {
	k := key(1)
	path, head := writeLog(t, k, 2)
	l, err := Open(path, k)
	if err != nil {
		t.Fatal(err)
	}
	h, err := l.Append(KindIntent, t0, payload{"quarantine", 9})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if h.Seq != head.Seq+1 {
		t.Fatalf("seq = %d after %d", h.Seq, head.Seq)
	}
	b := readFile(t, path)
	if got, err := verify(b, pub(k), Head{}); err != nil || got != h {
		t.Fatalf("head=%+v err=%v", got, err)
	}
}

func TestVerify_DetectsTampering(t *testing.T) {
	k := key(1)
	path, _ := writeLog(t, k, 4)
	orig := lines(t, path)

	cases := map[string]struct {
		edit func(ls [][]byte) [][]byte
		want error
	}{
		"changed payload": {func(ls [][]byte) [][]byte {
			ls[1] = bytes.Replace(ls[1], []byte(`"n":1`), []byte(`"n":7`), 1)
			return ls
		}, ErrTampered},
		"changed payload, hash recomputed": {func(ls [][]byte) [][]byte {
			return [][]byte{ls[0], rehash(t, bytes.Replace(ls[1], []byte(`"n":1`), []byte(`"n":7`), 1)), ls[2], ls[3]}
		}, ErrTampered},
		// The body and signature are intact, so only the hash check sees it.
		// Unchecked, Verify would report a head the attacker chose.
		"hash field changed on last line": {func(ls [][]byte) [][]byte {
			i := bytes.Index(ls[3], []byte(`"hash":"`)) + len(`"hash":"`)
			copy(ls[3][i:i+64], strings.Repeat("a", 64))
			return ls
		}, ErrTampered},
		// Framing changes keep the signed body but change the file. The log
		// must stay byte-exact, so each one is refused.
		"space added": {func(ls [][]byte) [][]byte {
			ls[1] = bytes.Replace(ls[1], []byte(`,"hash"`), []byte(`, "hash"`), 1)
			return ls
		}, ErrMalformed},
		"carriage return added": {func(ls [][]byte) [][]byte {
			ls[1] = bytes.Replace(ls[1], []byte("}\n"), []byte("}\r\n"), 1)
			return ls
		}, ErrMalformed},
		"members reordered": {func(ls [][]byte) [][]byte {
			var ln line
			if err := json.Unmarshal(bytes.TrimSuffix(ls[1], []byte("\n")), &ln); err != nil {
				t.Fatal(err)
			}
			ls[1] = []byte(`{"sig":"` + ln.Sig + `","hash":"` + ln.Hash + `","body":` + string(ln.Body) + "}\n")
			return ls
		}, ErrMalformed},
		"escape in hash": {func(ls [][]byte) [][]byte {
			i := bytes.Index(ls[1], []byte(`"hash":"`)) + len(`"hash":"`)
			ls[1] = append(append(bytes.Clone(ls[1][:i]), []byte(`\u00`+fmt.Sprintf("%x", ls[1][i]))...), ls[1][i+1:]...)
			return ls
		}, ErrMalformed},
		"deleted middle entry": {func(ls [][]byte) [][]byte {
			return [][]byte{ls[0], ls[2], ls[3]}
		}, ErrChainBroken},
		"moved entry": {func(ls [][]byte) [][]byte {
			return [][]byte{ls[0], ls[2], ls[1], ls[3]}
		}, ErrChainBroken},
		"duplicated entry": {func(ls [][]byte) [][]byte {
			return [][]byte{ls[0], ls[1], ls[1], ls[2], ls[3]}
		}, ErrChainBroken},
		"torn last line": {func(ls [][]byte) [][]byte {
			ls[3] = ls[3][:len(ls[3])/2]
			return ls
		}, ErrMalformed},
		"unknown member": {func(ls [][]byte) [][]byte {
			ls[0] = bytes.Replace(ls[0], []byte(`{"body"`), []byte(`{"x":1,"body"`), 1)
			return ls
		}, ErrMalformed},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := verify(join(c.edit(clone(orig))), pub(k), Head{})
			if !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
		})
	}
}

func clone(ls [][]byte) [][]byte {
	out := make([][]byte, len(ls))
	for i := range ls {
		out[i] = bytes.Clone(ls[i])
	}
	return out
}

// rehash plays an attacker without the key: it fixes the hash field of a
// changed line but cannot fix the signature.
func rehash(t *testing.T, line []byte) []byte {
	t.Helper()
	body, err := bodyOf(line)
	if err != nil {
		t.Fatal(err)
	}
	sum := entryHash(body)
	i := bytes.Index(line, []byte(`"hash":"`)) + len(`"hash":"`)
	out := bytes.Clone(line)
	copy(out[i:i+64], hex.EncodeToString(sum[:]))
	return out
}

func TestVerify_RejectsOtherKey(t *testing.T) {
	path, _ := writeLog(t, key(2), 2)
	b := readFile(t, path)
	if _, err := verify(b, pub(key(1)), Head{}); !errors.Is(err, ErrTampered) {
		t.Fatalf("err = %v, want ErrTampered", err)
	}
}

// Without a checkpoint, a log cut at the end still verifies: this test
// records that limit. With the checkpoint exported earlier, the cut shows.
func TestVerify_TruncationNeedsCheckpoint(t *testing.T) {
	k := key(1)
	path, head := writeLog(t, k, 3)
	ls := lines(t, path)
	cut := join(ls[:2])

	got, err := verify(cut, pub(k), Head{})
	if err != nil || got.Seq != 2 {
		t.Fatalf("without checkpoint: head=%+v err=%v (the cut is invisible by design)", got, err)
	}
	if _, err := verify(cut, pub(k), head); !errors.Is(err, ErrCheckpointMissing) {
		t.Fatalf("with checkpoint: err = %v, want ErrCheckpointMissing", err)
	}
	// Controls: the full log meets the checkpoint; an older checkpoint is met
	// by the cut log; a checkpoint with the right seq and a wrong hash fails.
	full := join(ls)
	if _, err := verify(full, pub(k), head); err != nil {
		t.Fatalf("full log, checkpoint: %v", err)
	}
	if _, err := verify(cut, pub(k), got); err != nil {
		t.Fatalf("cut log, older checkpoint: %v", err)
	}
	wrong := head
	wrong.Hash = strings.Repeat("a", 64)
	if _, err := verify(full, pub(k), wrong); !errors.Is(err, ErrCheckpointMissing) {
		t.Fatalf("wrong hash: err = %v", err)
	}
}

// Open must not append to a log that does not verify.
func TestOpen_RefusesBrokenLog(t *testing.T) {
	k := key(1)
	path, _ := writeLog(t, k, 3)
	ls := lines(t, path)
	for name, b := range map[string][]byte{
		"deleted middle": join([][]byte{ls[0], ls[2]}),
		"torn tail":      bytes.Join(ls, nil)[:len(bytes.Join(ls, nil))-5],
		// The last entry is whole and signed; only its newline is missing.
		// Appending after it would join two entries on one line.
		"no final newline": bytes.TrimSuffix(bytes.Join(ls, nil), []byte("\n")),
	} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(path, b, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Open(path, k); err == nil {
				t.Fatal("Open accepted a broken log")
			}
			after := readFile(t, path)
			if !bytes.Equal(after, b) {
				t.Fatal("Open changed a broken log")
			}
		})
	}
}

func TestAppend_RejectsBadInput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.jsonl")
	l, err := Open(path, key(1))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := l.Close(); err != nil {
			t.Error(err)
		}
	})
	if _, err := l.Append("other", t0, payload{}); err == nil {
		t.Error("accepted an unknown kind")
	}
	if _, err := l.Append(KindIntent, t0, strings.Repeat("x", MaxEntryBytes)); err == nil {
		t.Error("accepted an entry over MaxEntryBytes")
	}
	if _, err := l.Append(KindIntent, t0, func() {}); err == nil {
		t.Error("accepted a payload that is not JSON")
	}
	// Control: a good entry after the refusals gets seq 1.
	h, err := l.Append(KindIntent, t0, payload{"kill", 1})
	if err != nil || h.Seq != 1 {
		t.Fatalf("control: head=%+v err=%v", h, err)
	}
}

func TestAppend_ConcurrentCallsKeepChain(t *testing.T) {
	k := key(1)
	path := filepath.Join(t.TempDir(), "a.jsonl")
	l, err := Open(path, k)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			if _, err := l.Append(KindIntent, t0, payload{"kill", i}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	b := readFile(t, path)
	if h, err := verify(b, pub(k), Head{}); err != nil || h.Seq != 20 {
		t.Fatalf("head=%+v err=%v", h, err)
	}
}

func TestVerify_ErrorsDoNotCopyLog(t *testing.T) {
	k := key(1)
	path, _ := writeLog(t, k, 2)
	ls := lines(t, path)
	ls[1] = bytes.Replace(ls[1], []byte(`"kill"`), []byte(`"zzMARKERzz"`), 1)
	_, err := verify(join(ls), pub(k), Head{})
	if err == nil || strings.Contains(err.Error(), "zzMARKERzz") {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("err = %v, want the line number", err)
	}
}

func TestLoadKey(t *testing.T) {
	dir := t.TempDir()
	seed := bytes.Repeat([]byte{7}, ed25519.SeedSize)
	write := func(name, content string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := write("good", hex.EncodeToString(seed)+"\n", 0o600)
	k, err := LoadKey(good)
	if err != nil {
		t.Fatalf("control: %v", err)
	}
	if !k.Equal(ed25519.NewKeyFromSeed(seed)) {
		t.Fatal("LoadKey gave a different key")
	}
	for name, p := range map[string]string{
		"group readable": write("g", hex.EncodeToString(seed), 0o640),
		"short":          write("s", hex.EncodeToString(seed[:31]), 0o600),
		"not hex":        write("h", strings.Repeat("zz", 32), 0o600),
		"missing":        filepath.Join(dir, "none"),
	} {
		if _, err := LoadKey(p); err == nil {
			t.Errorf("%s: LoadKey accepted it", name)
		}
	}
}

func FuzzVerify(f *testing.F) {
	k := key(1)
	path := filepath.Join(f.TempDir(), "a.jsonl")
	l, err := Open(path, k)
	if err != nil {
		f.Fatal(err)
	}
	for i := range 3 {
		if _, err := l.Append(KindIntent, t0, payload{"kill", i}); err != nil {
			f.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		f.Fatal(err)
	}
	b := readFile(f, path)
	f.Add(b)
	f.Add([]byte("{}\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		h, err := verify(data, pub(k), Head{})
		if err == nil && h.Seq > 0 && !bytes.HasPrefix(b, data) {
			// Only the real log, or a prefix of it cut at a line end, can
			// verify under this key.
			t.Fatalf("verified a log that is not a prefix of the real one: head=%+v", h)
		}
	})
}

// signLine plays a signing defect: a line with a valid signature over any
// body. Verify must still check the body and its place in the chain.
func signLine(k ed25519.PrivateKey, body string) []byte {
	sum := entryHash([]byte(body))
	sig := ed25519.Sign(k, signed([]byte(body)))
	return []byte(`{"body":` + body + `,"hash":"` + hex.EncodeToString(sum[:]) +
		`","sig":"` + base64.StdEncoding.EncodeToString(sig) + `"}` + "\n")
}

func TestVerify_ChecksSignedEntries(t *testing.T) {
	k := key(1)
	zero := strings.Repeat("0", 64)
	other := strings.Repeat("b", 64)
	entry := func(seq int, prev, kind string) string {
		return fmt.Sprintf(`{"seq":%d,"prev":%q,"time":"2026-12-12T09:00:00Z","kind":%q,"payload":{}}`, seq, prev, kind)
	}
	cases := map[string]struct {
		log  []byte
		want error
	}{
		"first entry not seq 1":        {signLine(k, entry(2, zero, "intent")), ErrChainBroken},
		"first entry prev not genesis": {signLine(k, entry(1, other, "intent")), ErrChainBroken},
		"unknown kind":                 {signLine(k, entry(1, zero, "delete")), ErrMalformed},
		"unknown body member":          {signLine(k, `{"seq":1,"prev":"`+zero+`","time":"2026-12-12T09:00:00Z","kind":"intent","payload":{},"x":1}`), ErrMalformed},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := verify(c.log, pub(k), Head{}); !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
		})
	}
	// Control: a correct hand-signed first entry verifies.
	if _, err := verify(signLine(k, entry(1, zero, "intent")), pub(k), Head{}); err != nil {
		t.Fatalf("control: %v", err)
	}
}

func TestOpen_RejectsInconsistentKey(t *testing.T) {
	k := bytes.Clone(key(1))
	copy(k[ed25519.SeedSize:], pub(key(2))) // seed of key 1, public half of key 2
	if _, err := Open(filepath.Join(t.TempDir(), "a.jsonl"), k); err == nil {
		t.Fatal("Open accepted a key whose halves do not match")
	}
}

func TestVerify_CheckpointWithoutSeqIsAnError(t *testing.T) {
	k := key(1)
	path, head := writeLog(t, k, 2)
	b := readFile(t, path)
	if _, err := verify(b, pub(k), Head{Hash: head.Hash}); err == nil {
		t.Fatal("a checkpoint with a hash and no seq was ignored")
	}
}

func TestVerify_VisitErrorStops(t *testing.T) {
	k := key(1)
	path, _ := writeLog(t, k, 3)
	stop := errors.New("stop")
	calls := 0
	_, err := Verify(bytes.NewReader(readFile(t, path)), pub(k), VerifyOptions{Visit: func(Entry) error {
		calls++
		return stop
	}})
	if !errors.Is(err, stop) || calls != 1 {
		t.Fatalf("err=%v calls=%d", err, calls)
	}
}

func TestAppend_AfterCloseFails(t *testing.T) {
	l, err := Open(filepath.Join(t.TempDir(), "a.jsonl"), key(1))
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(KindIntent, t0, payload{}); err == nil {
		t.Fatal("Append after Close succeeded")
	}
}

// After a failed write the file may hold a torn line, so the Log refuses
// every later Append, even when the file works again.
func TestAppend_FailedWriteMarksLogBroken(t *testing.T) {
	dir := t.TempDir()
	l, err := Open(filepath.Join(dir, "a.jsonl"), key(1))
	if err != nil {
		t.Fatal(err)
	}
	good := l.f
	ro, err := os.Open(filepath.Join(dir, "a.jsonl")) //nolint:gosec // a test temp file
	if err != nil {
		t.Fatal(err)
	}
	l.f = ro // read-only: Write fails
	if _, err := l.Append(KindIntent, t0, payload{}); err == nil {
		t.Fatal("control: write to a read-only file succeeded")
	}
	l.f = good
	t.Cleanup(func() {
		if err := errors.Join(ro.Close(), l.Close()); err != nil {
			t.Error(err)
		}
	})
	if _, err := l.Append(KindIntent, t0, payload{}); err == nil {
		t.Fatal("Append succeeded after a failed write")
	}
}

func TestLoadKey_RejectsDirectory(t *testing.T) {
	dir := t.TempDir() // mode 0700, so only the file-type rule refuses it
	if _, err := LoadKey(dir); err == nil {
		t.Fatal("LoadKey accepted a directory")
	}
}

func TestAppend_AcceptsProposal(t *testing.T) {
	k := key(1)
	path := filepath.Join(t.TempDir(), "a.jsonl")
	l, err := Open(path, k)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []Kind{KindProposal, KindIntent, KindResult} {
		if _, err := l.Append(kind, t0, payload{"quarantine", 1}); err != nil {
			t.Fatalf("append %s: %v", kind, err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	var kinds []Kind
	_, err = Verify(bytes.NewReader(readFile(t, path)), pub(k), VerifyOptions{Visit: func(e Entry) error {
		kinds = append(kinds, e.Kind)
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	want := []Kind{KindProposal, KindIntent, KindResult}
	if fmt.Sprint(kinds) != fmt.Sprint(want) {
		t.Fatalf("kinds = %v, want %v", kinds, want)
	}
}

func TestAppend_InitOnlyFirst(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.jsonl")
	l, err := Open(path, key(1))
	if err != nil {
		t.Fatal(err)
	}
	h, err := l.Append(KindInit, t0, payload{"init", 0})
	if err != nil || h.Seq != 1 {
		t.Fatalf("init on empty log: head=%+v err=%v", h, err)
	}
	if _, err := l.Append(KindIntent, t0, payload{"kill", 1}); err != nil {
		t.Fatal(err)
	}
	before := readFile(t, path)
	if _, err := l.Append(KindInit, t0, payload{"init", 2}); !errors.Is(err, ErrInitNotFirst) {
		t.Fatalf("init after entries: err = %v, want ErrInitNotFirst", err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(readFile(t, path), before) {
		t.Fatal("refused init changed the log")
	}
}

// signedBody returns a line that Verify accepts as the entry seq, with the
// given prev and kind. The line is hand-signed, which Append never does for
// an out-of-place entry.
func signedBody(k ed25519.PrivateKey, seq int, prev, kind string) []byte {
	return signLine(k, fmt.Sprintf(`{"seq":%d,"prev":%q,"time":"2026-12-12T09:00:00Z","kind":%q,"payload":{}}`, seq, prev, kind))
}

func TestVerify_RefusesLateInit(t *testing.T) {
	k := key(1)
	zero := strings.Repeat("0", 64)
	intent1 := signedBody(k, 1, zero, "intent")

	// Negative: init at seq 2, after a valid entry 1. The chain is intact, so
	// only the init position rule can refuse it.
	h1 := lineHash(t, intent1)
	late := append(bytes.Clone(intent1), signedBody(k, 2, h1, "init")...)
	if _, err := verify(late, pub(k), Head{}); !errors.Is(err, ErrInitNotFirst) {
		t.Fatalf("init at seq 2: err = %v, want ErrInitNotFirst", err)
	}

	// Control: the same two entries, with init at seq 1 and intent at seq 2,
	// verify. The refusal is about position, not about the bytes.
	init1 := signedBody(k, 1, zero, "init")
	h := lineHash(t, init1)
	ok := append(bytes.Clone(init1), signedBody(k, 2, h, "intent")...)
	if _, err := verify(ok, pub(k), Head{}); err != nil {
		t.Fatalf("control: %v", err)
	}
}

// lineHash is the hash field of a hand-signed line, as Verify computes it.
func lineHash(t *testing.T, line []byte) string {
	t.Helper()
	body, err := bodyOf(line)
	if err != nil {
		t.Fatal(err)
	}
	sum := entryHash(body)
	return hex.EncodeToString(sum[:])
}
