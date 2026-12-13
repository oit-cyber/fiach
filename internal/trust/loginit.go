package trust

import (
	"encoding/json/v2"
	"fmt"

	"github.com/oit-cyber/fiach/internal/actionlog"
)

// LogInit is the payload of the first log entry. CheckInit binds the log to
// one customer through CustomerID. It checks only the form of PeopleSHA256
// (64 lowercase hex) and never compares it with a people list. The value is
// a record of the list at init, not a binding: a later people list that holds
// the same log key verifies the same log.
type LogInit struct {
	CustomerID   string `json:"customer_id"`
	PeopleSHA256 string `json:"people_sha256"`
}

func initErr(rule string) error { return fmt.Errorf("%w: %s", ErrLogInit, rule) }

// CheckInit checks that e is the first entry, of kind init, with a strictly
// decoded payload for customerID. The entry signature is already verified by
// actionlog.Verify.
func CheckInit(e actionlog.Entry, customerID string) error {
	if e.Seq != 1 {
		return initErr("entry is not seq 1")
	}
	if e.Kind != actionlog.KindInit {
		return initErr("entry is not kind init")
	}
	var p LogInit
	if err := json.Unmarshal(e.Payload, &p, json.RejectUnknownMembers(true)); err != nil {
		return initErr("payload does not decode")
	}
	if !isLowerHex64(p.PeopleSHA256) {
		return initErr("people_sha256 is not 64 lowercase hex")
	}
	if p.CustomerID != customerID {
		return initErr("customer_id differs")
	}
	return nil
}
