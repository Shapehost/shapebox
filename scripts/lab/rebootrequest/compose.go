// Package rebootrequest prepares offline, single-generation LW13 inventory
// requests. It has no filesystem, control-plane or inspection access.
package rebootrequest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// Review is independently supplied. Owners includes every held reservation
// and every additional owner retained in the root, regardless of eligibility
// for retirement. Never derive it from the rows being checked.
type Review struct {
	NodeID            string
	ObservationSHA256 string
	GenerationSHA256  string
	Root              hostruntime.RecoveryRootDescriptor
	Profile           hostruntime.Profile
	Limits            hostruntime.FleetLimits
	Owners            []hostruntime.RecoveryOwnerClaim
}

// OwnerRow projects an authenticated control-plane owner for this boot.
// OwnerOperationID is the original machine operation, not a later restart.
type OwnerRow struct {
	NodeID, GenerationSHA256 string
	Claim                    hostruntime.RecoveryOwnerClaim
}

var (
	id             = regexp.MustCompile(`^[0-9a-f]{32}$`)
	errObservation = errors.New("invalid or unpinned pre-reboot observation")
	errScope       = errors.New("invalid qualification lane or fleet configuration")
	errOwners      = errors.New("incomplete or inconsistent recovery owners")
)

func digest(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Compose returns exact request bytes and the SHA-256 for the inspector.
// A match establishes consistency with Review only. The caller must establish
// provenance, freshness and completeness of both inputs independently.
func Compose(r Review, before []byte, rows []OwnerRow) ([]byte, string, error) {
	var o hostruntime.GenerationObservation
	if len(before) > hostruntime.MaxRebootContractBytes || digest(before) != r.ObservationSHA256 ||
		json.Unmarshal(before, &o) != nil || !o.Valid() || !o.Generation.ValidQualificationGeneration() || o.SHA256 != r.GenerationSHA256 {
		return nil, "", errObservation
	}
	// reboot-observe uses json.Encoder.Encode. Exact comparison also rejects
	// duplicate keys, aliases, unknown fields and extra JSON values.
	canonical, err := json.Marshal(o)
	if err != nil || !bytes.Equal(before, append(canonical, '\n')) {
		return nil, "", errObservation
	}
	if !validScope(r, o.Generation) {
		return nil, "", errScope
	}
	if len(rows) == 0 || len(rows) > 1024 || len(rows) != len(r.Owners) {
		return nil, "", errOwners
	}
	expected := make(map[string]hostruntime.RecoveryOwnerClaim, len(rows))
	machines := make(map[string]bool, len(rows))
	for _, c := range r.Owners {
		if !id.MatchString(c.OwnerOperationID) || !id.MatchString(c.ProjectID) || !id.MatchString(c.MachineID) || machines[c.MachineID] || expected[c.OwnerOperationID].MachineID != "" {
			return nil, "", errOwners
		}
		expected[c.OwnerOperationID] = c
		machines[c.MachineID] = true
	}
	owners := make([]hostruntime.RecoveryOwnerClaim, 0, len(rows))
	for _, row := range rows {
		c := row.Claim
		want, ok := expected[c.OwnerOperationID]
		if !ok || want != c || row.NodeID != r.NodeID || row.GenerationSHA256 != o.SHA256 {
			return nil, "", errOwners
		}
		delete(expected, c.OwnerOperationID)
		owners = append(owners, c)
	}
	sort.Slice(owners, func(i, j int) bool { return owners[i].OwnerOperationID < owners[j].OwnerOperationID })
	q := hostruntime.RecoveryInventoryRequest{
		Version: 2, GenerationWorkspaceRole: hostruntime.RecoveryQualificationLane,
		NodeID: r.NodeID, Root: r.Root, FleetProfile: r.Profile, FleetLimits: r.Limits,
		OldGeneration: o.Generation, Owners: owners,
	}
	raw, err := json.Marshal(q)
	if err != nil || len(raw) > hostruntime.MaxRebootContractBytes {
		return nil, "", errScope
	}
	return raw, digest(raw), nil
}

func clean(s string) bool { return utf8.ValidString(s) && strings.IndexFunc(s, unicode.IsControl) < 0 }

func validScope(r Review, g hostruntime.HostGeneration) bool {
	p := r.Profile
	if r.NodeID == "" || len(r.NodeID) > 128 || !clean(r.NodeID) || !r.Root.Valid() || !r.Limits.Valid() ||
		p.Version != 1 || p.UID == 0 || p.GID == 0 || len(p.PreviewPorts) > 64 ||
		(p.PersistentNetworkMode != "" && p.PersistentNetworkMode != "isolated_no_nic" && p.PersistentNetworkMode != "restricted_ipv4_egress") ||
		r.Root.FilesystemType != g.FilesystemType || g.WorkspaceDevice == 0 ||
		(g.ResourceEnvelope != nil && g.ResourceEnvelope.Fleet != r.Limits) {
		return false
	}
	root := r.Root.Components[len(r.Root.Components)-1]
	if root.Path != p.Workspace || root.Identity.Device != g.WorkspaceDevice || r.Root.AllowedParent.Identity.Inode == g.WorkspaceInode {
		return false
	}
	// Root.Valid binds the parent and every component to the same device.
	// Mirror RecoveryRootRegistration.boundTo: the qualification lane
	// cannot alias the root or any of its registered ancestors.
	for _, component := range r.Root.Components {
		if component.Identity.Inode == g.WorkspaceInode {
			return false
		}
	}
	paths := []string{p.Firecracker.Path, p.Jailer.Path, p.Kernel.Path, p.RootFS.Path, p.DataDisk.Path}
	if p.CgroupRoot != "" {
		paths = append(paths, p.CgroupRoot)
	}
	initrd := ""
	if p.Initrd != nil {
		paths = append(paths, p.Initrd.Path)
		initrd = p.Initrd.SHA256
		if initrd == "" {
			return false
		}
	}
	for _, s := range paths {
		if !clean(s) || len(s) > 4096 || !path.IsAbs(s) || s == "/" || path.Clean(s) != s || strings.Contains(s, "\\") {
			return false
		}
	}
	a := g.Artifacts
	if p.Firecracker.SHA256 != a.Firecracker || p.Jailer.SHA256 != a.Jailer ||
		p.Kernel.SHA256 != a.Kernel || p.RootFS.SHA256 != a.RootFS ||
		p.DataDisk.SHA256 != a.DataDisk || initrd != a.Initrd ||
		p.RuntimeProfileSHA256 != g.RuntimeProfileSHA256 || !reflect.DeepEqual(p.RuntimeProfile, g.RuntimeProfile) {
		return false
	}
	// Mirror qualificationLaneProfile's wire-visible fields. The Linux reader
	// separately checks the actual lane directory and all of its identities.
	p.Workspace = path.Join(p.Workspace, "qualification")
	p.PersistentNetworkMode = "restricted_ipv4_egress"
	lane, err := json.Marshal(p)
	return err == nil && digest(lane) == g.ProfileSHA256
}
