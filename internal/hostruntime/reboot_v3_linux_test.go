//go:build linux

package hostruntime

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

// rebootTreeDigest records every entry below dir (identity, mode, owner,
// size, mtime and symlink target), so a refused call can be shown to create,
// lock-file or rewrite nothing.
func rebootTreeDigest(t *testing.T, dir string) string {
	t.Helper()
	var lines []string
	e := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		st := info.Sys().(*syscall.Stat_t)
		target := ""
		if info.Mode()&os.ModeSymlink != 0 {
			target, _ = os.Readlink(p)
		}
		lines = append(lines, fmt.Sprintf("%s %d:%d %o %d:%d %d %d %s", p, st.Dev, st.Ino, info.Mode(), st.Uid, st.Gid, info.Size(), info.ModTime().UnixNano(), target))
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

// TestRebootV3RefusedByHostExecutors runs every host recovery entry point on
// a real retained qualification-lane root with a well-formed version 3
// contract derived from the root's real inventory, and requires the typed
// reboot_registration_v3_unsupported refusal with the root, the recovery
// registry and every lock untouched (design §7 step 2: inventory and the
// executors). The same root still inventories as version 2.
func TestRebootV3RefusedByHostExecutors(t *testing.T) {
	q, _, _, _ := inventoryWarmFixtureConfigured(t, func(q *RecoveryInventoryRequest) { configureInventoryLane(t, q) })
	g2, e := InspectRecoveryInventory(context.Background(), q)
	if e != nil || g2.Version != 2 {
		t.Fatal("version 2 lane inventory", e)
	}
	now := time.Now().UTC()
	anchor := q.OldGeneration
	set := rebootV3SortedSet(anchor, rebootV3Member(anchor, rebootV3Digest("9")))

	g3 := g2
	g3.Version = RebootRegistrationVersion3
	g3.QualifiedGeneration = nil
	g3.QualifiedGenerations = set
	current := anchor
	current.BootID = "11234567-89ab-cdef-0123-456789abcdef"
	r3 := RecoveryRootRegistration{Version: RebootRegistrationVersion3, GenerationWorkspaceRole: RecoveryQualificationLane, RegistrationID: strings.Repeat("b", 32), NodeID: q.NodeID, OldGeneration: anchor, OldGenerationSHA256: anchor.hash(), OldGenerations: set, OldGenerationsSHA256: RebootGenerationSetSHA256(set), CurrentGeneration: current, CurrentGenerationSHA256: current.hash(), Root: q.Root, RootDescriptorSHA256: q.Root.SHA256(), GraphSHA256: rebootHash("graph", g3), IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute)}
	if !r3.wellFormed() || !g3.wellFormed() || !r3.boundTo(g3) {
		t.Fatal("version 3 contract derived from the real root is not well-formed; the gates would be untested")
	}
	owner := q.Owners[0]
	_, owners, operations := collectionSelected(g3, owner.ProjectID, owner.MachineID)
	c3 := RebootRetirementCommand{Version: RebootRegistrationVersion3, ProjectID: owner.ProjectID, MachineID: owner.MachineID, OperationID: strings.Repeat("6", 32), SelectedOwnerIDs: owners, SelectedOperationIDs: operations, Registration: r3, RegistrationSHA256: rebootHash("registration", r3), FenceEpoch: 1, FenceSHA256: rebootV3Digest("b"), IssuedAt: now, ProcessStateLossAcknowledged: true}
	col3 := RebootCollectionCommand{Version: RebootRegistrationVersion3, OperationID: strings.Repeat("4", 32), ProjectID: owner.ProjectID, MachineID: owner.MachineID, RetirementOperationID: c3.OperationID, RetirementCommandSHA256: rebootHash("command", c3), RetirementResultSHA256: rebootV3Digest("c"), SelectedOwnerIDs: owners, SelectedOperationIDs: operations, OwnerSubgraphSHA256: RebootCollectionOwnerSubgraphSHA256(g3, owner.ProjectID, owner.MachineID), Registration: r3, RegistrationSHA256: c3.RegistrationSHA256, Reservations: RebootCollectionReservations{MachineDiskMiB: 8192, Checkpoints: []RebootCollectionCheckpointHold{}, ResumeCopies: []RebootCollectionCopyHold{}}, IssuedAt: now, StorageLossAcknowledged: true}
	if !col3.version3VariantValid(g3) {
		t.Fatal("version 3 collection fixture malformed")
	}

	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	state := filepath.Join(q.Root.AllowedParent.Path, "recovery-state")
	if e = os.Mkdir(state, 0700); e != nil {
		t.Fatal(e)
	}
	identity, e := RecoveryRegistryIdentity(state)
	if e != nil {
		t.Fatal(e)
	}
	policy := RebootRecoveryPolicy{StateDirectory: state, StateDirectoryIdentity: identity, NodeID: q.NodeID, PublicKey: signer.PublicKey(), AllowedParents: []string{q.Root.AllowedParent.Path}}
	observation := GenerationObservation{Version: 1, Scope: "generation_observation", Generation: current, SHA256: current.hash()}
	observe := func(context.Context) (GenerationObservation, error) {
		t.Error("generation observed for version 3 authority")
		return observation, nil
	}
	retireGrant, e := signer.SignCheckpoint(executiongrant.RebootRetirementScope, rebootHash("command", c3), q.NodeID, current.hash(), c3.OperationID, now, now.Add(30*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	prepareGrant, e := signer.SignRebootPreparation(rebootHash("command", c3), q.NodeID, current.hash(), c3.OperationID, now, now.Add(60*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	authority := RebootCollectionAuthority{Version: 1, OperationID: col3.OperationID, CommandSHA256: rebootHash("collection-command", col3)}
	collectGrant, e := signer.SignCheckpoint(executiongrant.RebootCollectionScope, authority.SHA256(), q.NodeID, current.hash(), col3.OperationID, now, now.Add(executiongrant.RebootCollectionMaxLifetime))
	if e != nil {
		t.Fatal(e)
	}

	tree := rebootTreeDigest(t, q.Root.AllowedParent.Path)
	q3 := q
	q3.Version = RebootRegistrationVersion3
	q3.OldGenerations = set
	steps := []struct {
		name, artifact string
		run            func() error
	}{
		{"inventory", "inventory_request", func() error { _, e := InspectRecoveryInventory(context.Background(), q3); return e }},
		{"retirement", "retirement_command", func() error {
			_, e := RetireRegisteredRoot(context.Background(), policy, RebootRetirementExecution{Command: c3, Graph: g3, Grant: retireGrant}, observe)
			return e
		}},
		{"preparation", "retirement_command", func() error {
			m := NewRebootPreparationManager(context.Background(), policy, observe)
			defer m.Close()
			_, e := m.Prepare(context.Background(), RebootRetirementExecution{Command: c3, Graph: g3, Grant: prepareGrant})
			return e
		}},
		{"collection", "collection_command", func() error {
			_, e := CollectRegisteredRoot(context.Background(), policy, RebootCollectionExecution{Command: col3, Graph: g3, Authority: authority, Grant: collectGrant}, observe)
			return e
		}},
		// The version 2 command over the version 3 graph and registration is
		// refused for the registration, not as a version 2 command.
		{"retirement registration", "registration", func() error {
			c := c3
			c.Version = 2
			_, e := RetireRegisteredRoot(context.Background(), policy, RebootRetirementExecution{Command: c, Graph: g3, Grant: retireGrant}, observe)
			return e
		}},
	}
	for _, step := range steps {
		t.Run(step.name, func(t *testing.T) {
			requireRebootV3Refusal(t, step.run(), step.artifact)
			if after := rebootTreeDigest(t, q.Root.AllowedParent.Path); after != tree {
				t.Fatal("refused version 3 call changed the retained root or registry")
			}
		})
	}
	again, e := InspectRecoveryInventory(context.Background(), q)
	if e != nil || again.SHA256() != g2.SHA256() {
		t.Fatal("version 2 inventory changed after version 3 refusals", e)
	}
}
