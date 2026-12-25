package resiliencedrill

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func passedRecord(t *testing.T, id string) Record {
	t.Helper()
	d, ok := Lookup(id)
	if !ok {
		t.Fatal(id)
	}
	start := time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC)
	r := Record{Version: 1, DrillID: id, Revision: strings.Repeat("a", 40), Environment: "lab-node-a, lab-node-b; firecracker 1.16.0", StartedAt: start, FaultInjectedAt: start.Add(time.Minute), FaultClearedAt: start.Add(6 * time.Minute), FinishedAt: start.Add(10 * time.Minute), Observations: map[string]string{}, Verdict: VerdictPassed, Deviations: []string{}, CleanupVerified: true}
	if id == "m7-network-partition" {
		r.Partition = &NetworkPartition{Variant: "blackhole"}
	}
	for _, e := range d.RequiredEvidence() {
		r.Observations[e.Key] = "sha256:" + strings.Repeat("b", 64)
	}
	return r
}

func TestRecordValidation(t *testing.T) {
	for _, d := range Catalog() {
		if e := ValidateRecord(passedRecord(t, d.ID)); e != nil {
			t.Fatal(d.ID, e)
		}
	}
	cases := map[string]func(*Record){
		"unknown drill":    func(r *Record) { r.DrillID = "m7-unknown" },
		"short revision":   func(r *Record) { r.Revision = "abc" },
		"version":          func(r *Record) { r.Version = 2 },
		"missing evidence": func(r *Record) { delete(r.Observations, "plan_during") },
		"unexpected key":   func(r *Record) { r.Observations["free_text"] = "x" },
		"blank evidence":   func(r *Record) { r.Observations["plan_during"] = " \t\n" },
		"blank deviation":  func(r *Record) { r.Verdict = VerdictFailed; r.Deviations = []string{" "} },
		"empty value":      func(r *Record) { r.Observations["plan_during"] = "" },
		"out of order":     func(r *Record) { r.FaultClearedAt = r.FaultInjectedAt.Add(-time.Second) },
		"missing time":     func(r *Record) { r.FinishedAt = time.Time{} },
		"passed deviation": func(r *Record) { r.Deviations = []string{"duplicate runtime"} },
		"passed uncleaned": func(r *Record) { r.CleanupVerified = false },
		"failed no reason": func(r *Record) { r.Verdict = VerdictFailed },
		"unknown verdict":  func(r *Record) { r.Verdict = "ok" },
		"private key":      func(r *Record) { r.Observations["plan_during"] = "-----BEGIN PRIVATE KEY-----\nMII" },
		"dsn password":     func(r *Record) { r.Observations["plan_during"] = "postgres://user:hunter2@db/x" },
		"token assignment": func(r *Record) { r.Environment = "token=abc" },
		"bearer":           func(r *Record) { r.Observations["plan_during"] = "Authorization header was Bearer abcdefghijkl" },
		"presigned url":    func(r *Record) { r.Observations["plan_during"] = "https://s3/x?X-Amz-Signature=abc" },
		"secret deviation": func(r *Record) { r.Verdict = VerdictFailed; r.Deviations = []string{"password: x"} },
		"oversize value":   func(r *Record) { r.Observations["plan_during"] = strings.Repeat("x", maxObservationBytes+1) },
		"nul byte":         func(r *Record) { r.Environment = "lab\x00" },
	}
	for name, mutate := range cases {
		r := passedRecord(t, "m7-network-partition")
		mutate(&r)
		if e := ValidateRecord(r); !errors.Is(e, ErrInvalidRecord) {
			t.Fatal(name, e)
		}
	}
	failed := passedRecord(t, "m7-database-outage")
	failed.Verdict, failed.Deviations, failed.CleanupVerified = VerdictFailed, []string{"mutation returned 201 during outage"}, false
	if e := ValidateRecord(failed); e != nil {
		t.Fatal("failed record", e)
	}
	aborted := passedRecord(t, "m7-host-power-loss")
	aborted.Verdict, aborted.CleanupVerified = VerdictAborted, false
	aborted.Observations = map[string]string{"revision": strings.Repeat("c", 40)}
	if e := ValidateRecord(aborted); e != nil {
		t.Fatal("aborted record may be partial", e)
	}
}

func TestDecodeRecordIsStrictAndBounded(t *testing.T) {
	if _, e := DecodeRecord(strings.NewReader(`{"version":1,"unknown":true}`)); !errors.Is(e, ErrInvalidRecord) {
		t.Fatal("unknown field", e)
	}
	if _, e := DecodeRecord(strings.NewReader(`{"version":1} {}`)); !errors.Is(e, ErrInvalidRecord) {
		t.Fatal("trailing data", e)
	}
	if _, e := DecodeRecord(strings.NewReader(`{"environment":"` + strings.Repeat("x", MaxRecordBytes) + `"}`)); !errors.Is(e, ErrInvalidRecord) {
		t.Fatal("oversize", e)
	}
	r, e := DecodeRecord(strings.NewReader(`{"version":1,"drill_id":"m7-node-drain"}`))
	if e != nil || r.DrillID != "m7-node-drain" {
		t.Fatal(e)
	}
}

func TestAmbiguousDrillRecordsRejected(t *testing.T) {
	for _, raw := range []string{
		`{"partition":{"variant":"blackhole","variant":"rst_then_partial"}}`,
		`{"partition":{"partial_started_at":"invalid"}}`,
		`{"partition":{"unknown":true}}`,
		`{"verdict":"failed","verdict":"passed"}`,
		`{"cleanup_verified":false,"Cleanup_Verified":true}`,
		`{"observations":{"plan_during":"token=private","plan_\u0064uring":"safe"}}`,
		`{"version":1}]`, `{"version":1}}`,
	} {
		if _, err := DecodeRecord(strings.NewReader(raw)); !errors.Is(err, ErrInvalidRecord) {
			t.Errorf("accepted ambiguous record %q", raw)
		}
	}
}

func TestInvalidRecordNamesAreNotEchoed(t *testing.T) {
	const secret = "token=private"
	for _, field := range []string{"drill", "evidence"} {
		r := passedRecord(t, "m7-network-partition")
		if field == "drill" {
			r.DrillID = secret
		} else {
			r.Observations[secret] = "unexpected"
		}
		if err := ValidateRecord(r); !errors.Is(err, ErrInvalidRecord) || strings.Contains(err.Error(), secret) {
			t.Fatalf("unsafe validation error for %s", field)
		}
	}
}

func TestHostPowerLossPassRequiresFiveMinutesOff(t *testing.T) {
	testPassRequiresDuration(t, "m7-host-power-loss", 5*time.Minute)
}

func TestDatabaseOutagePassRequiresTwoMinutes(t *testing.T) {
	testPassRequiresDuration(t, "m7-database-outage", 2*time.Minute)
}

func testPassRequiresDuration(t *testing.T, id string, minimum time.Duration) {
	t.Helper()
	for _, duration := range []time.Duration{0, minimum - time.Nanosecond, minimum, minimum + time.Second} {
		rec := passedRecord(t, id)
		rec.FaultClearedAt = rec.FaultInjectedAt.Add(duration)
		err := ValidateRecord(rec)
		if duration < minimum && !errors.Is(err, ErrInvalidRecord) || duration >= minimum && err != nil {
			t.Errorf("fault duration %s: %v", duration, err)
		}
		rec.Verdict = VerdictAborted
		rec.CleanupVerified = false
		if err := ValidateRecord(rec); err != nil {
			t.Errorf("aborted duration %s: %v", duration, err)
		}
		rec.Verdict = VerdictFailed
		rec.Deviations = []string{"fault interrupted"}
		if err := ValidateRecord(rec); err != nil {
			t.Errorf("failed duration %s: %v", duration, err)
		}
	}
}

func TestNetworkPartitionTiming(t *testing.T) {
	testPassRequiresDuration(t, "m7-network-partition", 5*time.Minute)
	r := passedRecord(t, "m7-network-partition")
	at := func(offset time.Duration) *time.Time {
		when := r.FaultInjectedAt.Add(offset)
		return &when
	}
	for _, tc := range []struct {
		name             string
		partition        *NetworkPartition
		pass, incomplete bool
	}{
		{"legacy", nil, false, true},
		{"unselected", &NetworkPartition{}, false, true},
		{"unknown", &NetworkPartition{Variant: "other"}, false, false},
		{"blackhole_transition", &NetworkPartition{Variant: "blackhole", PartialStartedAt: at(time.Minute)}, false, false},
		{"no_transition", &NetworkPartition{Variant: "rst_then_partial"}, false, true},
		{"before", &NetworkPartition{Variant: "rst_then_partial", PartialStartedAt: at(-time.Second)}, false, false},
		{"after", &NetworkPartition{Variant: "rst_then_partial", PartialStartedAt: at(6 * time.Minute)}, false, false},
		{"short", &NetworkPartition{Variant: "rst_then_partial", PartialStartedAt: at(30*time.Second - time.Nanosecond)}, false, true},
		{"boundary", &NetworkPartition{Variant: "rst_then_partial", PartialStartedAt: at(30 * time.Second)}, true, true},
		{"longer", &NetworkPartition{Variant: "rst_then_partial", PartialStartedAt: at(time.Minute)}, true, true},
		{"empty_partial", &NetworkPartition{Variant: "rst_then_partial", PartialStartedAt: at(5 * time.Minute)}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := r
			rec.Partition = tc.partition
			for _, verdict := range []string{VerdictPassed, VerdictAborted, VerdictFailed} {
				rec.Verdict = verdict
				want := tc.pass
				if verdict != VerdictPassed {
					want = tc.incomplete
				}
				if verdict == VerdictFailed {
					rec.Deviations = []string{"partition interrupted"}
				}
				err := ValidateRecord(rec)
				if want && err != nil || !want && !errors.Is(err, ErrInvalidRecord) {
					t.Errorf("%s: expected valid=%t, got %v", verdict, want, err)
				}
			}
		})
	}
	other := passedRecord(t, "m7-node-drain")
	other.Partition = r.Partition
	if !errors.Is(ValidateRecord(other), ErrInvalidRecord) {
		t.Fatal("partition attached to unrelated drill")
	}
}
