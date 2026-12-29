package hostruntime

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

func TestDecodeCleanupReport(t *testing.T) {
	target := cleanupInspectionTargetFixture(t)
	m := target.Suspended.Manifest
	at := target.Suspended.CompletedAt.Add(time.Minute)
	q := CleanupInspection{Target: target, Challenge: strings.Repeat("ab", 16), IssuedAt: at, ExpiresAt: at.Add(30 * time.Second)}
	matches := checkpoint.SourceDiskObservation{Status: checkpoint.SourceDiskMatches}
	d := checkpoint.DamageDiagnosis{
		Version: checkpoint.DamageDiagnosisVersion, CheckpointID: m.CheckpointID, ManifestSHA256: m.SHA256(),
		Trigger: checkpoint.DamageTriggerCleanup, ObservedAt: at, Class: checkpoint.DamageD5,
		SourceRoot: matches, SourceData: matches, OwnershipPhase: "source_exited", OwnershipRevision: 1,
	}
	for i, name := range checkpoint.DamageObjectNames {
		d.Objects[i] = checkpoint.ObjectObservation{Name: name, State: checkpoint.ObjectIntact,
			Observed: &checkpoint.ObjectIdentity{Inode: uint64(i + 1), Bytes: 1, SHA256: strings.Repeat("a", 64)}}
	}
	d.Objects[1] = checkpoint.ObjectObservation{Name: checkpoint.DataFileName, State: checkpoint.ObjectUnreadable, Errno: 5}
	owner := checkpoint.Ownership{Version: 1, CheckpointID: m.CheckpointID, ManifestSHA256: d.ManifestSHA256,
		Phase: d.OwnershipPhase, Revision: 1, SourceExit: &target.Suspended.SourceExit}
	journal, err := json.Marshal(owner)
	if err != nil {
		t.Fatal(err)
	}
	journal = append(journal, '\n')
	sum := sha256.Sum256(journal)
	d.Objects[6].Observed.Bytes = int64(len(journal))
	d.Objects[6].Observed.SHA256 = hex.EncodeToString(sum[:])

	// A retained report may need replay after expiry. Only the original
	// observation must lie inside the grant window.
	roundTrip := func(q CleanupInspection, d checkpoint.DamageDiagnosis) string {
		t.Helper()
		raw, err := cleanupReportMessage(q, d)
		if err != nil {
			t.Fatal("encode report", err)
		}
		got, err := decodeCleanupReport(raw, target, q.Challenge)
		if err != nil || got.SHA256() != q.SHA256() {
			t.Fatal("decode report", err)
		}
		return string(raw)
	}
	roundTrip(q, d)
	q.PreviousChallenge = strings.Repeat("cd", 16)
	d.ObservedAt = q.ExpiresAt.Add(-time.Nanosecond)
	body := roundTrip(q, d)
	stored, err := json.Marshal(retainCleanupReport(json.RawMessage(body)))
	if err != nil {
		t.Fatal(err)
	}
	if reopened, err := openCleanupReport(stored); err != nil || string(reopened) != body {
		t.Fatal("retained report", err)
	}
	changed := strings.Replace(string(stored), `"errno":5`, `"errno":6`, 1)
	if changed == string(stored) {
		t.Fatal("missing errno")
	}
	if _, err := openCleanupReport([]byte(changed)); err == nil {
		t.Fatal("changed diagnosis")
	}
	sample, err := decodeCleanupReport([]byte(body), target, q.Challenge)
	due := d.ObservedAt.Add(10 * time.Minute)
	if err != nil || !sample.allows(due) || sample.allows(due.Add(-time.Nanosecond)) {
		t.Fatal("D5 timing", err)
	}
	sample.retryable = false
	if sample.allows(due) {
		t.Fatal("continued non-D5 sample")
	}
	other := target
	other.Cleanup.OperationID = strings.Repeat("13", 16)
	if !other.Valid() {
		t.Fatal("invalid alternate delete")
	}
	reject := func(t *testing.T, raw string, pinned CleanupDamageTarget, challenge string) {
		t.Helper()
		got, err := decodeCleanupReport([]byte(raw), pinned, challenge)
		if err == nil || got.Challenge != "" || got.Target.Cleanup.OperationID != "" {
			t.Fatal("accepted or partially returned invalid report", err)
		}
	}
	reject(t, body, other, q.Challenge)
	reject(t, body, target, q.PreviousChallenge)
	replace := func(old, next string) string {
		t.Helper()
		if !strings.Contains(body, old) || old == next {
			t.Fatal("ineffective report mutation", old)
		}
		return strings.Replace(body, old, next, 1)
	}
	for _, tc := range []struct{ name, raw string }{
		{"duplicate", `{"challenge":"discarded",` + body[1:]},
		{"unknown", `{"extra":true,` + body[1:]},
		{"case_alias", replace(`"challenge":`, `"Challenge":`)},
		{"trailing_json", body + "{}"},
		{"trailing_space", body + " "},
		{"checkpoint", replace(m.CheckpointID, strings.Repeat("9", 32))},
		{"command", replace(target.Cleanup.SHA256(), other.Cleanup.SHA256())},
		{"inspection", replace(q.SHA256(), strings.Repeat("f", 64))},
		{"previous", replace(q.PreviousChallenge, strings.Repeat("8", 32))},
		{"long_window", replace(q.ExpiresAt.Format(time.RFC3339Nano), q.ExpiresAt.Add(time.Second).Format(time.RFC3339Nano))},
		{"early", replace(d.ObservedAt.Format(time.RFC3339Nano), at.Add(-time.Nanosecond).Format(time.RFC3339Nano))},
		{"expired", replace(d.ObservedAt.Format(time.RFC3339Nano), q.ExpiresAt.Format(time.RFC3339Nano))},
		{"nested_duplicate", replace(`"diagnosis":{`, `"diagnosis":{"version":0,`)},
		{"manifest", replace(d.ManifestSHA256, strings.Repeat("9", 64))},
		{"trigger", replace(checkpoint.DamageTriggerCleanup, checkpoint.DamageTriggerResumePreclaim)},
		{"class", replace(checkpoint.DamageD5, checkpoint.DamageD1)},
		{"journal", replace(d.Objects[6].Observed.SHA256, strings.Repeat("9", 64))},
	} {
		t.Run(tc.name, func(t *testing.T) { reject(t, tc.raw, target, q.Challenge) })
	}
}

func TestCleanupReportTip(t *testing.T) {
	id := func(n int) string { return fmt.Sprintf("%032x", n) }
	first := id(1)
	for _, tc := range []struct {
		name string
		next map[string]string
		want string
	}{
		{"empty", nil, ""},
		{"first", map[string]string{"": first}, first},
		{"chain", map[string]string{first: id(2), "": first}, id(2)},
		{"foreign", map[string]string{"": id(2)}, "invalid"},
		{"gap", map[string]string{"": first, id(2): id(3)}, "invalid"},
		{"cycle", map[string]string{"": first, first: id(2), id(2): first}, "invalid"},
		{"disconnected", map[string]string{"": first, id(2): id(3), id(3): id(2)}, "invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := cleanupReportTip(first, tc.next)
			if tc.want == "invalid" {
				if err == nil || got != "" {
					t.Fatal("accepted broken report chain")
				}
			} else if err != nil || got != tc.want {
				t.Fatal("wrong latest challenge", err)
			}
		})
	}
	next := map[string]string{"": first}
	for i := 1; i < 64; i++ {
		next[id(i)] = id(i + 1)
	}
	if got, err := cleanupReportTip(first, next); err != nil || got != id(64) {
		t.Fatal("64 reports", err)
	}
	next[id(64)] = id(65)
	if got, err := cleanupReportTip(first, next); err == nil || got != "" {
		t.Fatal("accepted 65 reports")
	}
}
