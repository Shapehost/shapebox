package nodeteardown

import (
	"slices"
	"strings"
)

const inventoryEvidencePrefix = "drain verifier passed; inventory reader accepted the root: request sha256 "

// These are the exact strings in the canonical v1 plan. Keep the existing
// planner encoding unchanged, including punctuation and digest order.
func inventoryWorkspaceEvidence(request, graph string) string {
	return inventoryEvidencePrefix + request + ", graph sha256 " + graph
}

const inventoryRetentionReason = "runtime workspace retained until the data-retention decision (Q1)"

// Private comparison only. A matching candidate provides no authority,
// freshness guarantee, or permission to apply. The original blocked plan
// and its workspace pins are captured under the planner's DATA lock.
type inventoryPlanBinding struct {
	requestSHA256, graphSHA256 string
	blockedDigest, workspace   string
	identity                   Identity
	blockers                   []Unattributed
}

// matchesPlan compares a separately built planner result. It never supplies
// a request to the planner or changes either plan. Reconstruct the blocked
// digest on a private copy to bind every other field, including the host,
// installation, decision, service units and complete action list.
func (b inventoryPlanBinding) matchesPlan(candidate Plan) bool {
	if !hexDigest.MatchString(b.blockedDigest) || !hexDigest.MatchString(b.requestSHA256) || !hexDigest.MatchString(b.graphSHA256) ||
		b.identity.Type != "directory" || b.identity.Inode == 0 || !candidate.Applicable || candidate.Unattributed == nil || len(candidate.Unattributed) != 0 ||
		candidate.Digest != candidate.digest() || candidate.checkRetention() != nil {
		return false
	}
	ws := b.workspace
	// The original plan can have only the pair and optional fork blockers.
	pair := Unattributed{Object: ws + "/paired-snapshots", Reason: ReasonInventoryRequired}
	restore := Unattributed{Object: ws + "/snapshot-restores", Reason: ReasonInventoryRequired}
	if len(b.blockers) < 1 || len(b.blockers) > 2 || b.blockers[0] != pair ||
		(len(b.blockers) == 2 && b.blockers[1] != restore) || !strings.HasPrefix(ws, candidate.Host.DataDir+"/") {
		return false
	}
	for _, a := range candidate.Actions {
		if a.Object == "/" || a.Object == ws || strings.HasPrefix(a.Object, ws+"/") || strings.HasPrefix(ws, a.Object+"/") {
			return false
		}
	}
	oi, ri := -1, -1
	for i, o := range candidate.Objects {
		if i > 0 && candidate.Objects[i-1].Path >= o.Path {
			return false
		}
		if o.Path != ws {
			continue
		}
		if oi >= 0 || o.Identity == nil || *o.Identity != b.identity {
			return false
		}
		want := Object{Path: ws, Identity: o.Identity, Class: ClassRuntime, State: "present", Disposition: DispositionRetain,
			Evidence: inventoryWorkspaceEvidence(b.requestSHA256, b.graphSHA256)}
		if o != want {
			return false
		}
		oi = i
	}
	for i, r := range candidate.Retained {
		if i > 0 && candidate.Retained[i-1].Object >= r.Object {
			return false
		}
		if r.Object != ws {
			continue
		}
		if ri >= 0 || r.Reason != inventoryRetentionReason {
			return false
		}
		ri = i
	}
	if oi < 0 || ri < 0 {
		return false
	}
	candidate.Objects = slices.Delete(slices.Clone(candidate.Objects), oi, oi+1)
	candidate.Retained = slices.Delete(slices.Clone(candidate.Retained), ri, ri+1)
	candidate.Unattributed = b.blockers
	candidate.Applicable = false
	return candidate.digest() == b.blockedDigest
}
