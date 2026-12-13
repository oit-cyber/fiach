package trust

import (
	"encoding/json/jsontext"
	"testing"

	"github.com/oit-cyber/fiach/internal/actionlog"
)

func TestCheckInit(t *testing.T) {
	hash := sha256Hex([]byte("x"))
	payload := jsontext.Value(`{"customer_id":"a","people_sha256":"` + hash + `"}`)
	e := actionlog.Entry{Seq: 1, Kind: actionlog.KindInit, Payload: payload}
	if err := CheckInit(e, "a"); err != nil {
		t.Fatalf("valid init refused: %v", err)
	}
	bad := map[string]actionlog.Entry{
		"other customer": e,
		"seq 2":          {Seq: 2, Kind: actionlog.KindInit, Payload: payload},
		"kind proposal":  {Seq: 1, Kind: actionlog.KindProposal, Payload: payload},
		"unknown member": {Seq: 1, Kind: actionlog.KindInit, Payload: jsontext.Value(`{"customer_id":"a","people_sha256":"` + hash + `","x":1}`)},
		"bad hash":       {Seq: 1, Kind: actionlog.KindInit, Payload: jsontext.Value(`{"customer_id":"a","people_sha256":"zz"}`)},
		"no payload":     {Seq: 1, Kind: actionlog.KindInit},
	}
	for name, entry := range bad {
		id := "a"
		if name == "other customer" {
			id = "b"
		}
		if err := CheckInit(entry, id); !errorsIs(err, ErrLogInit) {
			t.Errorf("%s: err = %v, want ErrLogInit", name, err)
		}
	}
}
