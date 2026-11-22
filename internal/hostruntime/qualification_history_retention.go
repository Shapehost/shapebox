package hostruntime

import (
	"sort"
	"time"
)

// Qualification history retention: the lane smoke journal and the
// qualification allocations in the shared persistent network pool.
//
// Every qualification run leaves an intent and a receipt in
// <lane>/operations, and (restricted network) an intent, active and released
// record in <root>/persistent-network. scanJournal refuses more than 2048
// journal entries (about 1024 renewals, 10.3 days at one renewal every 14.5
// minutes) and readPool refuses more than 1024 allocations (fewer renewals
// still, since tenant allocations share the pool). Before this change nothing
// removed either.
//
// A lane operation X is referenced by:
//
//   - its capture and acceptance in <root>/qualification-provenance: a capture
//     lookup verifies X's receipt in the journal (lookupQualificationProvenanceLocked);
//   - the node agent's progress for its current challenge, which looks X up
//     or fences it during recovery. The node holds one challenge at a time and
//     asks for a new one only once the previous one was accepted or its
//     generation changed (nodeclient prepareQualificationLocked), so this is
//     always the newest operation;
//   - Run and Fence for X itself, which return the receipt or refuse;
//   - X's pool records, which the reboot inventory binds to X's receipt, and
//     which qualificationFenceResidue treats as proof that X ran;
//   - nothing else: checkpoint manifests, transition, retirement and recovery
//     sessions reach X only through its capture.
//
// Retention therefore keeps every operation that
//
//  1. has a capture or acceptance on disk (after the capture prune);
//  2. is among the qualificationHistoryRetainNewest newest receipts;
//  3. completed within qualificationHistoryMinAge (margin for operator
//     diagnosis; challenges live 6 minutes, acceptances 16);
//  4. is the challenge about to run;
//  5. has any pool record that is not a released qualification claim of X,
//     or is still unfinished (an intent without receipt fails the scan).
//
// Fences are never removed: they durably forbid a never-started challenge and
// are rare (one per operator recovery).
//
// Removal order for each pruned X, with a directory fsync after each step:
// the journal intent (X's receipt becomes a lone receipt, which every lane
// journal reader accepts as complete evidence), then X's pool intent and
// active records, then its pool released record, then the lone receipt. Every state a process
// death or power cut can leave is therefore one the live readers (scanJournal,
// readPool) and the reboot inventory accept, and the receipt, the last record
// of X anywhere, outlives every other.
const (
	qualificationHistoryRetainNewest = 16
	qualificationHistoryMinAge       = 24 * time.Hour
)

// qualificationHistoryPool is what retention sees of one pool allocation.
type qualificationHistoryPool struct {
	Namespace string
	Released  bool
}

// qualificationHistoryVictims returns the lane operations retention removes,
// oldest first. receipts are the completed journal operations (including
// lone receipts), captured the operation IDs with any record in the capture
// directory, pool the allocations by ID.
func qualificationHistoryVictims(receipts map[string]Receipt, captured map[string]bool, pool map[string]qualificationHistoryPool, running string, now time.Time) []string {
	ids := make([]string, 0, len(receipts))
	for id := range receipts {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		a, b := receipts[ids[i]], receipts[ids[j]]
		if !a.StartedAt.Equal(b.StartedAt) {
			return a.StartedAt.After(b.StartedAt)
		}
		return ids[i] > ids[j]
	})
	var out []string
	for i, id := range ids {
		r := receipts[id]
		if i < qualificationHistoryRetainNewest || id == running || captured[id] || r.CompletedAt.IsZero() || r.CompletedAt.Add(qualificationHistoryMinAge).After(now) {
			continue
		}
		if p, ok := pool[id]; ok && (!p.Released || p.Namespace != "ac-qualification-"+id) {
			continue
		}
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := receipts[out[i]], receipts[out[j]]
		if !a.StartedAt.Equal(b.StartedAt) {
			return a.StartedAt.Before(b.StartedAt)
		}
		return out[i] < out[j]
	})
	return out
}
