package hostruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
)

// Observe the original helper's post-exit resources without running cleanup.
// A missing claim is not a release, even if its slot has since been reused.
func (s *persistentSession) stopResourcesAbsent(ctx context.Context) bool {
	if ctx.Err() != nil || !operationPattern.MatchString(s.id) || s.ownership.OperationID != s.id ||
		s.cg != filepath.Join(persistentCgroup, s.id) || s.namespace != "ac-persistent-"+s.id ||
		s.ns != "/run/netns/"+s.namespace || s.cgOwned || s.netCreated ||
		s.restoreNetworkStage != nil || s.restoreNetworkRequest != nil || s.checkpointExit != nil ||
		persistentDeleteResourcesAbsent(s.id) != nil {
		return false
	}
	owner, err := poolOwner()
	if err != nil || owner != recoveryOwner(s.ownership) {
		return false
	}
	if s.ownership.NetworkMode == "isolated_no_nic" {
		return s.network == nil && s.ownership.NetworkClaimSHA256 == "" &&
			interruptedStartAbsent(ctx, s.p, s.id) == nil && ctx.Err() == nil
	}
	n := s.network
	if s.ownership.NetworkMode != "restricted_ipv4_egress" || n == nil {
		return false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.workspace == "" || n.workspace != s.p.networkWorkspace || n.net == nil || n.net.namespace != s.namespace ||
		!n.allocated || !n.active || !n.released || n.staged || n.claim.CreatedAt.After(s.ownership.PreparedAtUTC) ||
		n.claim.ID != s.id || n.claim.Namespace != s.namespace || n.claim.Owner != owner ||
		n.net.outer != "acpo"+s.id[:10] || n.net.inner != "acpi"+s.id[:10] || n.net.table != "acpn_"+s.id[:12] {
		return false
	}
	lock, err := poolLock(ctx)
	if err != nil {
		return false
	}
	defer lock.Close()
	match := func() bool {
		entries, _, raw, err := readPoolRecordBytes(n.workspace)
		entry := entries[s.id]
		if err != nil || !entry.Active || !entry.Released || entry.Staged || entry.Claim != n.claim || len(raw[s.id]) != 3 {
			return false
		}
		active, err := json.Marshal(n.claim)
		if err != nil {
			return false
		}
		intent, err := json.Marshal(poolBase(n.claim))
		sum := sha256.Sum256(active)
		return err == nil && hex.EncodeToString(sum[:]) == s.ownership.NetworkClaimSHA256 &&
			bytes.Equal(raw[s.id][".intent.json"], intent) && bytes.Equal(raw[s.id][".active.json"], active) &&
			bytes.Equal(raw[s.id][".released.json"], active)
	}
	if !match() || ctx.Err() != nil {
		return false
	}
	exists, err := n.namespacePresent(ctx)
	return err == nil && !exists && n.verifyGoneLocked(ctx) == nil && match() &&
		persistentDeleteResourcesAbsent(s.id) == nil && ctx.Err() == nil
}
