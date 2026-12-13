package graph

import (
	"crypto/sha256"
	"encoding/hex"
)

// Node labels.
const (
	LabelHost          = "Host"
	LabelZone          = "Zone"
	LabelAccount       = "Account"
	LabelSoftware      = "Software"
	LabelVulnerability = "Vulnerability"
	LabelCollection    = "Collection"
	LabelMeta          = "Meta"
)

// Edge types.
const (
	EdgeFlowsTo        = "FLOWS_TO"
	EdgeRemoteLogon    = "REMOTE_LOGON"
	EdgeLoggedOn       = "LOGGED_ON"
	EdgeInZone         = "IN_ZONE"
	EdgeConduit        = "CONDUIT"
	EdgeInstalled      = "INSTALLED"
	EdgeAffectedBy     = "AFFECTED_BY"
	EdgeFromCollection = "FROM_COLLECTION"
)

// keyProperty is the node property that holds Key, and that the uniqueness
// rule of each label covers.
const keyProperty = "key"

const keyPrefix = "fiach.key.v1"

// allLabels lists every label that gets a uniqueness rule.
var allLabels = []string{LabelHost, LabelZone, LabelAccount, LabelSoftware, LabelVulnerability, LabelCollection, LabelMeta}

// Key returns the hex SHA-256 of keyPrefix, 0x1f, label, and then each field
// with a 0x1f before it. The separator makes the field boundaries part of the
// hash, so ("a","bc") and ("ab","c") differ. The same input always gives the
// same key, so a rerun of an import upserts the same nodes.
func Key(label string, fields ...string) string {
	h := sha256.New()
	h.Write([]byte(keyPrefix))
	h.Write([]byte{0x1f})
	h.Write([]byte(label))
	for _, f := range fields {
		h.Write([]byte{0x1f})
		h.Write([]byte(f))
	}
	return hex.EncodeToString(h.Sum(nil))
}
