package hostruntime

import (
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"
)

// Pure retention-rule tests: no filesystem, no privileges.

const retentionStep = 14*time.Minute + 30*time.Second

var retentionBase = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)

func retentionID(i int) string { return fmt.Sprintf("%032x", i+1) }

func retentionGen(g int) string { return strings.Repeat(fmt.Sprintf("%x", g%16), 64) }

// retentionRecord is renewal i of lane generation gen, accepted for node
// "node" one second after it completed unless accepted is false.
func retentionRecord(i, gen int, accepted bool) qualificationRetentionRecord {
	at := retentionBase.Add(time.Duration(i) * retentionStep)
	r := qualificationRetentionRecord{ID: retentionID(i), SHA256: strings.Repeat("c", 64), Lane: retentionGen(gen), CompletedAt: at}
	if accepted {
		r.Accepted = &QualificationProvenanceAcceptance{NodeID: "node", AcceptedAt: at.Add(time.Second), ValidUntil: at.Add(time.Second + 15*time.Minute)}
	}
	return r
}

func retentionKept(keep map[string]bool) []string {
	var out []string
	for id, ok := range keep {
		if ok {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

func TestQualificationSourceWindowMirrorsTheHelperSourceBinding(t *testing.T) {
	var records []qualificationRetentionRecord
	for i := 0; i < 10; i++ {
		records = append(records, retentionRecord(i, 1, i != 7))
	}
	records = append(records, retentionRecord(10, 2, true)) // another generation
	created := retentionBase.Add(8*retentionStep + time.Minute)
	m := qualificationManifestRef{NodeID: "node", NodeGenerationSHA256: retentionGen(1), CreatedAt: created}
	// Newest first: 8 is the newest capture completed by creation; 7 was
	// never accepted; 9 completed after creation; 10 is another generation.
	if got, want := qualificationSourceWindowIDs(records, m), []string{retentionID(8), retentionID(6)}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("window %v, want %v", got, want)
	}
	for name, mutate := range map[string]func(*qualificationManifestRef, []qualificationRetentionRecord){
		// The acceptance must be for the manifest's node.
		"foreign-node": func(m *qualificationManifestRef, _ []qualificationRetentionRecord) { m.NodeID = "other" },
		// The capture must be of the manifest's source generation.
		"other-generation": func(m *qualificationManifestRef, _ []qualificationRetentionRecord) {
			m.NodeGenerationSHA256 = retentionGen(3)
		},
	} {
		mm, rr := m, append([]qualificationRetentionRecord(nil), records...)
		mutate(&mm, rr)
		if got := qualificationSourceWindowIDs(rr, mm); len(got) != 0 {
			t.Fatalf("%s: window %v", name, got)
		}
	}
	// An acceptance after creation + 5 s does not qualify; exactly + 5 s does.
	late := append([]qualificationRetentionRecord(nil), records...)
	a := *late[8].Accepted
	a.AcceptedAt = created.Add(5*time.Second + time.Nanosecond)
	late[8].Accepted = &a
	if got := qualificationSourceWindowIDs(late, m); fmt.Sprint(got) != fmt.Sprint([]string{retentionID(6), retentionID(5)}) {
		t.Fatalf("late acceptance window %v", got)
	}
	a.AcceptedAt = created.Add(5 * time.Second)
	if got := qualificationSourceWindowIDs(late, m); got[0] != retentionID(8) {
		t.Fatalf("boundary acceptance window %v", got)
	}
	// Completion exactly at creation qualifies; a nanosecond later does not.
	edge := append([]qualificationRetentionRecord(nil), records...)
	edge[9].CompletedAt = created
	edge[9].Accepted = &QualificationProvenanceAcceptance{NodeID: "node", AcceptedAt: created, ValidUntil: created.Add(15 * time.Minute)}
	if got := qualificationSourceWindowIDs(edge, m); got[0] != retentionID(9) {
		t.Fatalf("completion at creation %v", got)
	}
	edge[9].CompletedAt = created.Add(time.Nanosecond)
	if got := qualificationSourceWindowIDs(edge, m); got[0] != retentionID(8) {
		t.Fatalf("completion after creation %v", got)
	}
	// Equal completion times order by challenge ID, deterministically.
	tie := []qualificationRetentionRecord{retentionRecord(1, 1, true), retentionRecord(2, 1, true), retentionRecord(3, 1, true)}
	for i := range tie {
		tie[i].CompletedAt = retentionBase
		tie[i].Accepted.AcceptedAt = retentionBase
	}
	m.CreatedAt = retentionBase
	if got := qualificationSourceWindowIDs(tie, m); fmt.Sprint(got) != fmt.Sprint([]string{retentionID(3), retentionID(2)}) {
		t.Fatalf("tie order %v", got)
	}
}

func TestQualificationRetentionKeepsEveryReference(t *testing.T) {
	var records []qualificationRetentionRecord
	for i := 0; i < 40; i++ {
		records = append(records, retentionRecord(i, 1, i < 30))
	}
	now := records[39].CompletedAt.Add(time.Minute)
	manifest := qualificationManifestRef{NodeID: "node", NodeGenerationSHA256: retentionGen(1), CreatedAt: records[12].CompletedAt.Add(time.Minute)}
	keep := qualificationRetained(records, []qualificationManifestRef{manifest}, retentionID(3), now)
	want := map[string]string{}
	for i := 32; i < 40; i++ {
		want[retentionID(i)] = "newest"
	}
	want[retentionID(29)] = "newest accepted"
	want[retentionID(12)] = "source window"
	want[retentionID(11)] = "source window"
	want[retentionID(3)] = "running challenge"
	if got := retentionKept(keep); len(got) != len(want) {
		t.Fatalf("kept %v, want %v", got, want)
	}
	for id, why := range want {
		if !keep[id] {
			t.Fatalf("%s (%s) not kept: %v", id, why, retentionKept(keep))
		}
	}
	// An acceptance valid within the grace window is kept as a possible
	// transition target, even when it is not among the newest.
	now = records[25].Accepted.ValidUntil.Add(qualificationProvenanceAcceptedGrace - time.Second)
	keep = qualificationRetained(records, nil, "", now)
	for _, i := range []int{29, 28, 27, 26, 25} {
		if !keep[retentionID(i)] {
			t.Fatalf("recently valid acceptance %d pruned: %v", i, retentionKept(keep))
		}
	}
	if keep[retentionID(20)] {
		t.Fatal("long-expired acceptance kept")
	}
	if !qualificationRetained(records, nil, "", now.Add(48*time.Hour))[retentionID(29)] {
		t.Fatal("newest accepted capture pruned once its acceptance expired")
	}
}

// TestQualificationRetentionLongRunStaysBounded simulates 320 renewals (about
// 3.2 days at the node's 14.5-minute cadence, past the old 256-capture
// ceiling) with intermittent acceptance failures, a helper upgrade (new lane
// generation) and checkpoints suspended along the way. Every checkpoint's
// source window survives to the end, and the retained set stays far below the
// cap.
func TestQualificationRetentionLongRunStaysBounded(t *testing.T) {
	var records []qualificationRetentionRecord
	var manifests []qualificationManifestRef
	windows := map[int][]string{}
	maxKept := 0
	gen := 1
	for i := 0; i < 320; i++ {
		now := retentionBase.Add(time.Duration(i)*retentionStep - time.Minute)
		running := retentionID(i)
		keep := qualificationRetained(records, manifests, running, now)
		var next []qualificationRetentionRecord
		for _, r := range records {
			if keep[r.ID] {
				next = append(next, r)
			}
		}
		records = next
		// Every source window computed earlier is unchanged by the prune.
		for at, w := range windows {
			if got := qualificationSourceWindowIDs(records, manifests[at]); fmt.Sprint(got) != fmt.Sprint(w) {
				t.Fatalf("renewal %d: window of checkpoint %d changed from %v to %v", i, at, w, got)
			}
		}
		if i == 200 {
			gen = 2 // helper upgrade: a new lane generation
		}
		records = append(records, retentionRecord(i, gen, i%11 != 5))
		if len(records) > maxKept {
			maxKept = len(records)
		}
		if len(records) >= qualificationProvenanceMaxRecords {
			t.Fatalf("renewal %d reached the cap", i)
		}
		if i%23 == 9 {
			m := qualificationManifestRef{NodeID: "node", NodeGenerationSHA256: retentionGen(gen), CreatedAt: retentionBase.Add(time.Duration(i)*retentionStep + time.Minute)}
			manifests = append(manifests, m)
			// Acceptances arrive one second after completion, before the
			// window is read here, so it is final.
			windows[len(manifests)-1] = qualificationSourceWindowIDs(records, m)
			if len(windows[len(manifests)-1]) == 0 {
				t.Fatalf("checkpoint at renewal %d has no source", i)
			}
		}
	}
	bound := qualificationProvenanceRetainNewest + 1 + 6 + qualificationSourceWindow*len(manifests)
	if maxKept > bound {
		t.Fatalf("retained %d captures, bound %d", maxKept, bound)
	}
	t.Logf("320 renewals, %d checkpoints: at most %d captures retained (bound %d, cap %d)", len(manifests), maxKept, bound, qualificationProvenanceMaxRecords)
}
