package upgradegrant

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func rebootRollbackReceiptFixture() RebootRollbackReceipt {
	source := fullReceipt()
	evidence := *source.Completion
	evidence.Files = append(evidence.Files[:2], evidence.Files[3:]...)
	at := time.Unix(1700000000, 0).UTC()
	evidence.StageTimes = nil
	for i := 0; i < 7; i++ {
		evidence.StageTimes = append(evidence.StageTimes, at.Add(time.Duration(i)*time.Second))
	}
	evidence.StageTimes = append(evidence.StageTimes, at.Add(8*time.Second))
	r := RebootRollbackReceipt{
		RollbackReceipt: RollbackReceipt{
			UnverifiedReceipt: UnverifiedReceipt{
				Binding: source.Binding, Stages: append(CompletedStages()[:7], "rollback_intent"),
				Outcome: "rolled_back", Evidence: evidence,
			},
			RestoredCgroupInode: 42, VerifiedAt: at.Add(9 * time.Second),
		},
		RebootVersion: 1, PreviousBootID: "01234567-89ab-cdef-0123-456789abcdef", BootID: "11234567-89ab-cdef-0123-456789abcdef",
		CheckpointSHA256: strings.Repeat("e", 64), DecisionSHA256: strings.Repeat("f", 64),
		HelperInvocation: strings.Repeat("4", 32), NodeInvocation: strings.Repeat("5", 32),
		HeartbeatSequence: 11, RecoveredAt: at.Add(7 * time.Second),
	}
	qualification := sha256.Sum256([]byte("independently retained reboot qualification"))
	r.QualificationSHA256 = hex.EncodeToString(qualification[:])
	// This explicit wire construction follows the retained journal spelling;
	// it is independent of the validator's struct serialization.
	previous := r.Binding.PlanSHA256
	for _, name := range r.Stages {
		raw := `{"Stage":"` + name + `","Binding":{"FromReceiptSHA256":"` + r.Binding.FromReceiptSHA256 +
			`","PlanSHA256":"` + r.Binding.PlanSHA256 + `","AuthorizationSHA256":"` + r.Binding.AuthorizationSHA256 +
			`"},"PreviousSHA256":"` + previous + `"}`
		digest := sha256.Sum256([]byte(raw))
		previous = hex.EncodeToString(digest[:])
	}
	r.LastStageSHA256 = previous
	return r
}

func TestRebootRollbackReceipt(t *testing.T) {
	r := rebootRollbackReceiptFixture()
	if !r.Valid() || !r.RollbackReceipt.MatchesSwappedHistory() || r.RollbackReceipt.Valid() || r.UnverifiedReceipt.Valid() {
		t.Fatal("reboot receipt did not remain distinct from ordinary outcomes")
	}
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := ParseRebootRollbackReceipt(raw)
	if !ok || !reflect.DeepEqual(got, r) {
		t.Fatal("canonical reboot receipt did not round trip")
	}
	if _, ok := ParseTerminal(raw); ok {
		t.Fatal("reboot receipt became a terminal report")
	}
	if (Terminal{Authorization: r.Binding.AuthorizationSHA256, Plan: r.Binding.PlanSHA256,
		Receipt: r.CheckpointSHA256, Outcome: r.Outcome}).Valid() {
		t.Fatal("ordinary terminal validation accepted rolled_back")
	}
	legacy, err := json.Marshal(r.RollbackReceipt)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ParseRebootRollbackReceipt(legacy); ok {
		t.Fatal("historical same-boot receipt accepted as reboot evidence")
	}
	for _, at := range []time.Time{r.Evidence.StageTimes[6], r.Evidence.StageTimes[7]} {
		r.RecoveredAt = at
		if !r.Valid() {
			t.Fatal("valid recovery boundary refused")
		}
	}
	r.VerifiedAt = r.Evidence.StageTimes[7]
	if !r.Valid() {
		t.Fatal("valid verification boundary refused")
	}
}

func TestRebootRollbackReceiptRefusal(t *testing.T) {
	for name, mutate := range map[string]func(*RebootRollbackReceipt){
		"version":               func(r *RebootRollbackReceipt) { r.RebootVersion++ },
		"outcome":               func(r *RebootRollbackReceipt) { r.Outcome = "completed" },
		"missing_stage":         func(r *RebootRollbackReceipt) { r.Stages = r.Stages[:7] },
		"extra_stage":           func(r *RebootRollbackReceipt) { r.Stages = append(r.Stages, "completed") },
		"stage_order":           func(r *RebootRollbackReceipt) { r.Stages[5], r.Stages[6] = r.Stages[6], r.Stages[5] },
		"wrong_last_stage":      func(r *RebootRollbackReceipt) { r.LastStageSHA256 = strings.Repeat("4", 64) },
		"changed_plan":          func(r *RebootRollbackReceipt) { r.Binding.PlanSHA256 = strings.Repeat("4", 64) },
		"changed_source":        func(r *RebootRollbackReceipt) { r.Binding.FromReceiptSHA256 = strings.Repeat("4", 64) },
		"changed_authorization": func(r *RebootRollbackReceipt) { r.Binding.AuthorizationSHA256 = strings.Repeat("4", 64) },
		"empty_boot":            func(r *RebootRollbackReceipt) { r.BootID = "" },
		"uppercase_boot":        func(r *RebootRollbackReceipt) { r.PreviousBootID = strings.ToUpper(r.PreviousBootID) },
		"zero_boot":             func(r *RebootRollbackReceipt) { r.BootID = "00000000-0000-0000-0000-000000000000" },
		"same_boot":             func(r *RebootRollbackReceipt) { r.BootID = r.PreviousBootID },
		"empty_helper":          func(r *RebootRollbackReceipt) { r.HelperInvocation = "" },
		"zero_node":             func(r *RebootRollbackReceipt) { r.NodeInvocation = strings.Repeat("0", 32) },
		"same_invocation":       func(r *RebootRollbackReceipt) { r.NodeInvocation = r.HelperInvocation },
		"identity_alias":        func(r *RebootRollbackReceipt) { r.NodeInvocation = strings.ReplaceAll(r.BootID, "-", "") },
		"missing_checkpoint":    func(r *RebootRollbackReceipt) { r.CheckpointSHA256 = "" },
		"zero_decision":         func(r *RebootRollbackReceipt) { r.DecisionSHA256 = strings.Repeat("0", 64) },
		"uppercase_qualification": func(r *RebootRollbackReceipt) {
			r.QualificationSHA256 = strings.ToUpper(r.QualificationSHA256)
		},
		"same_evidence_pin":   func(r *RebootRollbackReceipt) { r.DecisionSHA256 = r.CheckpointSHA256 },
		"binding_alias":       func(r *RebootRollbackReceipt) { r.CheckpointSHA256 = r.Binding.PlanSHA256 },
		"file_digest_alias":   func(r *RebootRollbackReceipt) { r.Evidence.Files[1].SHA256 = r.Evidence.Files[0].SHA256 },
		"zero_file_digest":    func(r *RebootRollbackReceipt) { r.Evidence.Files[0].SHA256 = strings.Repeat("0", 64) },
		"zero_sequence":       func(r *RebootRollbackReceipt) { r.HeartbeatSequence = 0 },
		"negative_sequence":   func(r *RebootRollbackReceipt) { r.HeartbeatSequence = -1 },
		"zero_inode":          func(r *RebootRollbackReceipt) { r.RestoredCgroupInode = 0 },
		"missing_files":       func(r *RebootRollbackReceipt) { r.Evidence.Files = r.Evidence.Files[:3] },
		"forwarding":          func(r *RebootRollbackReceipt) { r.Evidence.Files = fullReceipt().Completion.Files },
		"file_identity_alias": func(r *RebootRollbackReceipt) { r.Evidence.Files[1].Inode = r.Evidence.Files[0].Inode },
		"file_owner":          func(r *RebootRollbackReceipt) { r.Evidence.Files[0].UID++ },
		"ready":               func(r *RebootRollbackReceipt) { r.Evidence.Ready = "ready" },
		"same_generation":     func(r *RebootRollbackReceipt) { r.Evidence.ToGenerationSHA256 = r.Evidence.FromGenerationSHA256 },
		"missing_times":       func(r *RebootRollbackReceipt) { r.Evidence.StageTimes = nil },
		"zero_recovered":      func(r *RebootRollbackReceipt) { r.RecoveredAt = time.Time{} },
		"non_utc_recovered":   func(r *RebootRollbackReceipt) { r.RecoveredAt = r.RecoveredAt.In(time.FixedZone("other", 3600)) },
		"before_swap":         func(r *RebootRollbackReceipt) { r.RecoveredAt = r.Evidence.StageTimes[6].Add(-time.Nanosecond) },
		"after_intent":        func(r *RebootRollbackReceipt) { r.RecoveredAt = r.Evidence.StageTimes[7].Add(time.Nanosecond) },
		"before_intent_verified": func(r *RebootRollbackReceipt) {
			r.VerifiedAt = r.Evidence.StageTimes[7].Add(-time.Nanosecond)
		},
		"future_verified": func(r *RebootRollbackReceipt) { r.VerifiedAt = time.Now().UTC().Add(time.Hour) },
	} {
		t.Run(name, func(t *testing.T) {
			r := rebootRollbackReceiptFixture()
			mutate(&r)
			if r.Valid() {
				t.Fatal("accepted malformed reboot recovery")
			}
			raw, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			got, ok := ParseRebootRollbackReceipt(raw)
			if ok || !reflect.DeepEqual(got, RebootRollbackReceipt{}) {
				t.Fatal("parser returned malformed reboot recovery")
			}
		})
	}
}

func TestParseRebootRollbackReceiptCanonical(t *testing.T) {
	raw, err := json.Marshal(rebootRollbackReceiptFixture())
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]byte{
		"empty":          nil,
		"null":           []byte("null"),
		"oversized":      bytes.Repeat([]byte(" "), (16<<10)+1),
		"newline":        append(bytes.Clone(raw), '\n'),
		"leading_space":  append([]byte(" "), raw...),
		"trailing_data":  append(bytes.Clone(raw), []byte("{}")...),
		"unknown":        append([]byte(`{"unexpected":true,`), raw[1:]...),
		"duplicate":      append([]byte(`{"reboot_version":1,`), raw[1:]...),
		"null_alias":     append([]byte(`{"RebootVersion":null,`), raw[1:]...),
		"nested_unknown": bytes.Replace(raw, []byte(`"Binding":{`), []byte(`"Binding":{"unexpected":true,`), 1),
		"nested_duplicate": bytes.Replace(raw, []byte(`"evidence":{"version":1,`),
			[]byte(`"evidence":{"version":1,"version":1,`), 1),
		"explicit_null":   bytes.Replace(raw, []byte(`"reboot_version":1`), []byte(`"reboot_version":null`), 1),
		"different_order": bytes.Replace(raw, []byte(`"reboot_version":1,`), nil, 1),
		"escaped_name":    bytes.Replace(raw, []byte(`"boot_id":`), []byte(`"boot\u005fid":`), 1),
	} {
		if name == "different_order" {
			raw = append(append(bytes.Clone(raw[:len(raw)-1]), []byte(`,"reboot_version":1`)...), '}')
		}
		t.Run(name, func(t *testing.T) {
			got, ok := ParseRebootRollbackReceipt(raw)
			if ok || !reflect.DeepEqual(got, RebootRollbackReceipt{}) {
				t.Fatal("accepted noncanonical reboot receipt")
			}
		})
	}
}
