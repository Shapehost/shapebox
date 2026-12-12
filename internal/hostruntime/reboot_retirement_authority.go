package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

// RebootRetirementExecution contains immutable CP authority plus its separately
// bounded graph artifact. It is not accepted by ordinary runtime dispatch.
type RebootRetirementExecution struct {
	Command RebootRetirementCommand `json:"command"`
	Graph   RecoveryGraph           `json:"graph"`
	Grant   executiongrant.Grant    `json:"grant"`
}

// RebootRecoveryPolicy comes only from protected administrator configuration.
// AllowedParents cannot be enlarged by a request or a signed project command.
type RebootRecoveryPolicy struct {
	StateDirectoryIdentity ObjectIdentity `json:"state_directory_identity"`
	StateDirectory         string         `json:"state_directory"`
	NodeID                 string         `json:"node_id"`
	PublicKey              string         `json:"public_key"`
	AllowedParents         []string       `json:"allowed_parents"`
}

func (p RebootRecoveryPolicy) authorize(c RebootRetirementCommand, g RecoveryGraph, grant executiongrant.Grant, current GenerationObservation, now time.Time) error {
	return p.authorizeScope(c, g, grant, current, now, executiongrant.RebootRetirementScope, c.SHA256For(g))
}

func (p RebootRecoveryPolicy) authorizeScope(c RebootRetirementCommand, g RecoveryGraph, grant executiongrant.Grant, current GenerationObservation, now time.Time, scope, hash string) error {
	if !c.ValidFor(g) || !current.Valid() || current.SHA256 != c.Registration.CurrentGenerationSHA256 {
		return ErrInvalid
	}
	if e := p.allowsRoot(c.Registration, g); e != nil {
		return e
	}
	if scope == executiongrant.RebootPreparationScope {
		return executiongrant.VerifyRebootPreparationFor(p.PublicKey, grant, hash, p.NodeID, current.SHA256, c.OperationID, now)
	}
	return executiongrant.VerifyCheckpointFor(p.PublicKey, grant, scope, hash, p.NodeID, current.SHA256, c.OperationID, now)
}

// authorizeCollection verifies the dedicated collection grant against the
// helper's own fresh observation. Unlike retirement, the current generation
// may differ from the registration's (a later repair after another reboot), but
// it must remain the same machine identity on a boot other than the old one.
func (p RebootRecoveryPolicy) authorizeCollection(in RebootCollectionExecution, current GenerationObservation, now time.Time) error {
	if !in.Valid() || !in.Command.CurrentGenerationAllowed(current) {
		return ErrInvalid
	}
	if e := p.allowsRootOnDevice(in.Command.Registration, in.Graph, current.Generation); e != nil {
		return e
	}
	return executiongrant.VerifyCheckpointFor(p.PublicKey, in.Grant, executiongrant.RebootCollectionScope, in.Authority.SHA256(), p.NodeID, current.SHA256, in.Command.OperationID, now)
}

// allowsRoot applies administrator configuration only: the request cannot
// enlarge AllowedParents or alias the private registry into retained storage.
func (p RebootRecoveryPolicy) allowsRoot(r RecoveryRootRegistration, g RecoveryGraph) error {
	return p.allowsRootOnDevice(r, g, r.CurrentGeneration)
}
func (p RebootRecoveryPolicy) allowsRootOnDevice(r RecoveryRootRegistration, g RecoveryGraph, current HostGeneration) error {
	if !p.StateDirectoryIdentity.Valid() || !filepath.IsAbs(p.StateDirectory) || filepath.Clean(p.StateDirectory) != p.StateDirectory || p.StateDirectory == "/" {
		return ErrInvalid
	}
	if len(p.AllowedParents) == 0 || len(p.AllowedParents) > 16 || p.NodeID == "" || p.PublicKey == "" || !r.ValidFor(g) || r.NodeID != p.NodeID {
		return ErrInvalid
	}
	// A bind alias must not turn the external registry into retained storage.
	identities := []ObjectIdentity{r.Root.AllowedParent.Identity, g.FleetDirectory.Identity}
	for _, component := range r.Root.Components {
		identities = append(identities, component.Identity)
	}
	for _, owner := range g.Owners {
		identities = append(identities, owner.Directory.Identity)
	}
	if g.NetworkDirectory != nil {
		identities = append(identities, g.NetworkDirectory.Identity)
	}
	for _, directory := range g.QualificationDirectories {
		identities = append(identities, directory.Identity)
	}
	for _, runtime := range g.RuntimeContexts {
		for _, directory := range runtime.Directories {
			identities = append(identities, directory.Identity)
		}
	}
	for _, identity := range identities {
		if r.CurrentGeneration.WorkspaceFilesystemUUID != "" {
			if !r.CurrentGeneration.workspaceStamp().Matches(identity.Device, current.WorkspaceDevice, current.workspaceStamp()) {
				return ErrInvalid
			}
			identity.Device = current.WorkspaceDevice
		}
		if p.StateDirectoryIdentity == identity {
			return ErrInvalid
		}
	}
	allowed := false
	seen := map[string]bool{}
	for _, parent := range p.AllowedParents {
		if !filepath.IsAbs(parent) || filepath.Clean(parent) != parent || parent == "/" || seen[parent] {
			return ErrInvalid
		}
		seen[parent] = true
		if parent == r.Root.AllowedParent.Path {
			allowed = true
		}
	}
	if !allowed {
		return ErrInvalid
	}
	return nil
}

func recoveryInventoryFromCommand(c RebootRetirementCommand, g RecoveryGraph) RecoveryInventoryRequest {
	claims := make([]RecoveryOwnerClaim, len(g.Owners))
	for i, o := range g.Owners {
		claims[i] = RecoveryOwnerClaim{o.OwnerOperationID, o.ProjectID, o.MachineID}
	}
	return RecoveryInventoryRequest{Version: c.Version, GenerationWorkspaceRole: c.Registration.GenerationWorkspaceRole, NodeID: c.Registration.NodeID, Root: c.Registration.Root, FleetProfile: g.FleetProfile, FleetLimits: g.FleetLimits, OldGeneration: c.Registration.OldGeneration, Owners: claims}
}

// RetireRegisteredRoot is recovery-only. A configured same-node observation and
// a dedicated grant are rechecked under exclusion before any durable mutation.
func RetireRegisteredRoot(ctx context.Context, p RebootRecoveryPolicy, in RebootRetirementExecution, observe func(context.Context) (GenerationObservation, error)) (RebootRetirementResult, error) {
	return retireRegisteredRoot(ctx, p, in, observe)
}

// WithRecoveryState binds administrator configuration without changing legacy
// serialized profile bytes or artifact/qualification hashes.
func WithRecoveryState(p Profile, directory string, identity ObjectIdentity) Profile {
	p.recoveryStateIdentity = identity
	p.recoveryStateDirectory = directory
	p.recoveryFleetRoot = p.Workspace
	return p
}

func recoveryAdmissionFence(p Profile) error {
	if p.recoveryStateDirectory == "" {
		return nil
	}
	if p.recoveryFleetRoot == "" || !p.recoveryStateIdentity.Valid() {
		return ErrInvalid
	}
	fenced, e := recoveryRegistryHasFence(p.recoveryStateDirectory, p.recoveryStateIdentity, rebootRootKey(p.recoveryFleetRoot))
	if e != nil {
		return ErrRecoveryRequired
	}
	if !fenced {
		return nil
	}

	// Any retained registry entry, including an interrupted empty directory or a
	// malformed entry, blocks ordinary admission. Only recovery dispatch reads it.
	return ErrRecoveryRequired
}

func rebootRootKey(root string) string {
	h := sha256.Sum256([]byte("agents-cloud-reboot-root-v1\x00" + root))
	return hex.EncodeToString(h[:])
}

func persistentProfileLock(p Profile) (*os.File, error) {
	f, e := persistentLock(p.Workspace)
	if e != nil {
		return nil, e
	}
	if e = recoveryAdmissionFence(p); e != nil {
		f.Close()
		return nil, e
	}
	return f, nil
}

// persistentProfileLockAt is persistentProfileLock of the owner workspace
// pinned as ws (SEC-90 slice 5f: the snapshot restore).
func persistentProfileLockAt(ws *os.File, p Profile) (*os.File, error) {
	f, e := persistentLockAt(ws)
	if e != nil {
		return nil, e
	}
	if e = recoveryAdmissionFence(p); e != nil {
		f.Close()
		return nil, e
	}
	return f, nil
}
