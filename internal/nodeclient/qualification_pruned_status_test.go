package nodeclient

import (
	"encoding/json"
	"testing"
)

// TestPrunedStatusReadsAsPlainAbsence: the control plane answers the status
// of a pruned key (docs/cp-qualification-row-retention.md §6 A.1, migration
// 0069) as found:false with the tombstone under "pruned". An agent without
// the node-side change (design §6 A.2, REV_S3 included) decodes it into the
// plain qualificationStatus, as a plain absence with no challenge, acceptance
// or retirement fields, so its recovery takes the unknown-key or
// record-missing path and never "invalid qualification status reply". The A.2
// agent reads the tombstone through qualificationStatusReply.
func TestPrunedStatusReadsAsPlainAbsence(t *testing.T) {
	reply := `{"found":false,"pruned":{"challenge_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","epoch":3,"generation_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","receipt_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","issued_at":"2026-11-24T10:00:00Z","expires_at":"2026-11-24T10:05:00Z","accepted_at":"2026-11-24T10:00:16Z","valid_until":"2026-11-24T10:15:16Z","removed_at":"2026-11-26T10:00:00Z"}}`
	var status qualificationStatus
	if e := json.Unmarshal([]byte(reply), &status); e != nil {
		t.Fatal(e)
	}
	if status.Found || status.Challenge != nil || status.Accepted != nil || status.RetiredAt != nil || status.RetirementKey != "" {
		t.Fatalf("pruned reply is not a plain absence: %+v", status)
	}
}
