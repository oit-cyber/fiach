package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/oit-cyber/fiach/internal/approval"
	"github.com/oit-cyber/fiach/internal/envelope"
	"github.com/oit-cyber/fiach/internal/ingest/velociraptor"
	"github.com/oit-cyber/fiach/internal/plan"
)

// A path the importer accepts must also pass the plan reader, or a Windows
// long path would import and then fail at the plan step. The two packages
// cannot import each other, so this top package holds the check.
func TestLimits_PathAgreesWithPlan(t *testing.T) {
	if velociraptor.MaxPathLen != plan.MaxFilePathBytes {
		t.Fatalf("velociraptor.MaxPathLen = %d, plan.MaxFilePathBytes = %d",
			velociraptor.MaxPathLen, plan.MaxFilePathBytes)
	}
}

// One token binds one plan item. The plan accepts any file path of up to
// MaxFilePathBytes bytes, so the token bound must hold the longest one in
// the worst JSON form. U+0001 is one byte in the path and six bytes
// (\u0001) in the JSON body. Without this, a long path reaches the approver
// and "fiach approve" cannot quarantine the file.
func TestLimits_TokenHoldsLongestPlanPath(t *testing.T) {
	op := ed25519.NewKeyFromSeed([]byte(strings.Repeat("o", ed25519.SeedSize)))
	ap := ed25519.NewKeyFromSeed([]byte(strings.Repeat("a", ed25519.SeedSize)))
	lk := ed25519.NewKeyFromSeed([]byte(strings.Repeat("l", ed25519.SeedSize)))
	pub := func(k ed25519.PrivateKey) ed25519.PublicKey { return ed25519.PublicKey(k[ed25519.SeedSize:]) }
	row := func(name, roles string, k ed25519.PrivateKey) string {
		return fmt.Sprintf("%s,%s,%s,%s\n", envelope.KeyID(pub(k)), name, roles, hex.EncodeToString(pub(k)))
	}
	list := "format,fiach.people.v1\nlog_key," + hex.EncodeToString(pub(lk)) + "\n" +
		"key_id,person,roles,public_key_hex\n" + row("Alex", "operator", op) + row("Sam", "approver", ap)
	people, err := approval.LoadPeople(strings.NewReader(list))
	if err != nil {
		t.Fatal(err)
	}
	operator, ok := people.Key(envelope.KeyID(pub(op)))
	if !ok {
		t.Fatal("operator missing")
	}
	now := time.Date(2026, 12, 14, 1, 0, 0, 0, time.UTC)
	req := approval.Request{
		RequestID: strings.Repeat("a1", 16), PlanHash: strings.Repeat("b2", 32),
		Action: plan.ActionQuarantine, AssetID: "host-01",
		Target: approval.Target{
			Kind: "file", FilePath: strings.Repeat("\x01", plan.MaxFilePathBytes),
			FileSHA256: strings.Repeat("ab", 32),
		},
		EvidenceHash: strings.Repeat("c3", 32), PolicyHash: strings.Repeat("d4", 32),
		PeopleSHA256: strings.Repeat("e5", 32), InventorySHA256: strings.Repeat("f6", 32),
		CustomerID: "acme-water", CustomerSHA256: strings.Repeat("a7", 32),
	}
	raw, err := approval.Sign(req, "CHG-1001", ap, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("token size at the longest path: %d bytes (limit %d)", len(raw), approval.MaxTokenBytes)
	if _, err := approval.Verify(raw, people, req, operator, now.Add(time.Minute)); err != nil {
		t.Fatalf("Verify refused the longest plan path: %v", err)
	}
	// Positive control: one byte over the limit must fail, so the check can fail.
	if _, err := approval.Verify(make([]byte, approval.MaxTokenBytes+1), people, req, operator, now); err == nil {
		t.Fatal("control: an oversize token passed Verify")
	}
}
