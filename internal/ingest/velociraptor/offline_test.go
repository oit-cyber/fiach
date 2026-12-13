package velociraptor

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

const offlineKey = "collection:" + "ab" + "cdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"

// An offline row is the version 1 row without ClientId: the collector runs
// with no server, so it has no client ID.
var (
	offlineFile    = strings.Replace(goodFile, `"ClientId":"C.0a1b2c3d4e5f6071",`, "", 1)
	offlineProcess = strings.Replace(goodProcess, `"ClientId":"C.0a1b2c3d4e5f6071",`, "", 1)
)

func parseOffline(t *testing.T, data []byte) ([]Hit, []Rejection, error) {
	t.Helper()
	var hits []Hit
	rej, err := ParseCollection(bytes.NewReader(data), testInput, offlineKey, func(h Hit) error {
		hits = append(hits, h)
		return nil
	})
	return hits, rej, err
}

func TestParseCollection_UsesTheGivenHostKey(t *testing.T) {
	data := []byte(offlineFile + "\n" + offlineProcess + "\n")
	hits, rej, err := parseOffline(t, data)
	if err != nil || len(rej) != 0 || len(hits) != 2 {
		t.Fatalf("hits=%d rej=%+v err=%v", len(hits), rej, err)
	}
	for _, h := range hits {
		if h.HostKey != offlineKey || h.ClientID != "" {
			t.Fatalf("hit = %+v", h)
		}
		if len(h.Ref.SourceIDs) != 1 || h.Ref.SourceIDs[0] != offlineKey {
			t.Fatalf("source IDs = %q", h.Ref.SourceIDs)
		}
	}
	if r := hits[1].Ref; r.Offset != int64(len(offlineFile)+1) || hexSum(data[r.Offset:r.Offset+r.Length]) != r.RecordSHA256 {
		t.Fatalf("second ref = %+v", r)
	}
}

// A row in a zip that names a client ID claims a server-enrolled host. The
// zip cannot prove that claim, so the row is rejected, not merged.
func TestParseCollection_RejectsClientID(t *testing.T) {
	hits, rej, err := parseOffline(t, []byte(goodFile+"\n"+offlineFile+"\n"))
	if err != nil || len(hits) != 1 || len(rej) != 1 || rej[0].Line != 1 || !errors.Is(rej[0].Err, ErrInvalidRow) {
		t.Fatalf("hits=%d rej=%+v err=%v", len(hits), rej, err)
	}
}

// The server path still needs ClientId: the offline row is not valid there.
func TestParse_StillRequiresClientID(t *testing.T) {
	hits, rej, err := parseAll(t, []byte(offlineFile+"\n"+goodFile+"\n"))
	if err != nil || len(hits) != 1 || len(rej) != 1 || rej[0].Line != 1 {
		t.Fatalf("hits=%d rej=%+v err=%v", len(hits), rej, err)
	}
	if hits[0].HostKey != "client:C.0a1b2c3d4e5f6071" {
		t.Fatalf("host key = %q", hits[0].HostKey)
	}
}

func TestParseCollection_RefusesEmptyHostKey(t *testing.T) {
	_, err := ParseCollection(strings.NewReader(offlineFile+"\n"), testInput, "", func(Hit) error { return nil })
	if err == nil {
		t.Fatal("an empty host key was accepted")
	}
}

// The end row is cut before the parse, so an end row that appears anywhere
// else is a row that breaks the contract.
func TestParseCollection_RejectsStrayEndRow(t *testing.T) {
	hits, rej, err := parseOffline(t, []byte(EndRow+offlineFile+"\n"))
	if err != nil || len(hits) != 1 || len(rej) != 1 || rej[0].Line != 1 {
		t.Fatalf("hits=%d rej=%+v err=%v", len(hits), rej, err)
	}
}
