//go:build linux

package hostruntime

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// Model the already-walked files without a privileged workspace. Give each
// capture its own clone identities, including when both disks match.
func repeatedCaptureInventory(t *testing.T, deletedID string, records ...snapshotRecord) (map[string]*inventorySnapshotSet, error) {
	t.Helper()
	s := recoveryInventorySnapshot{dirs: make(map[string]RecoveryRootComponent), files: make(map[string]*recoveryInventoryFile)}
	next := uint64(10)
	identity := func() ObjectIdentity {
		next++
		return ObjectIdentity{Device: 1, Inode: next}
	}
	dir := func(name string) {
		s.dirs[name] = RecoveryRootComponent{Path: "/workspace/" + name, Identity: identity(), Mode: 0700}
	}
	write := func(name string, v any) {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		s.files[name] = &recoveryInventoryFile{raw: raw, node: RecoveryGraphNode{
			Path: name, Mode: 0600, Links: 1, Identity: identity(), Size: int64(len(raw)), ContentSHA256: digest(raw),
		}}
	}
	dir(snapshotArtifactDirectory)
	for _, r := range records {
		prefix := snapshotArtifactDirectory + "/" + r.Command.SnapshotID
		dir(prefix)
		write(prefix+".intent.json", r)
		pair := snapshotPairSeal{Root: r.Root, Data: r.Data, ManifestSHA256: r.Manifest.SHA256()}
		pair.Root.Inode, pair.Data.Inode = identity().Inode, identity().Inode
		write(prefix+"/seals.json", pair)
		write(prefix+".ready.json", r)
		if r.Command.SnapshotID == deletedID {
			d := r.Command
			d.Action, d.OperationID = "delete", strings.Repeat("9", 32)
			d.IssuedAt = r.Manifest.CreatedAt.Add(time.Minute)
			d.SnapshotManifestSHA256 = pair.ManifestSHA256
			write(prefix+".delete.json", d)
			write(prefix+".deleted.json", d)
			continue
		}
		for member, seal := range map[string]retainedDiskSeal{"root.ext4": pair.Root, "data.ext4": pair.Data} {
			name := prefix + "/" + member
			s.files[name] = &recoveryInventoryFile{node: RecoveryGraphNode{
				Path: name, Mode: 0600, Links: 1, Identity: ObjectIdentity{seal.Device, seal.Inode},
				Size: seal.Bytes, ContentSHA256: seal.SHA256,
			}}
		}
	}
	return s.validatePairedSnapshots(RecoveryInventoryRequest{NodeID: records[0].Command.SourceNodeID})
}

func TestRecoveryRepeatedCapture(t *testing.T) {
	for _, state := range []string{"ready_ready", "ready_deleted"} {
		for _, change := range []string{"identical", "root", "data", "assignment", "successor"} {
			t.Run(state+"/"+change, func(t *testing.T) {
				first := snapshotTestRecord()
				first.Command.OperationID = strings.Repeat("6", 32)
				first.Manifest.Command = first.Command
				second := first
				second.Command.SnapshotID = strings.Repeat("b", 32)
				second.Command.OperationID = strings.Repeat("7", 32)
				second.Command.IssuedAt = first.Manifest.CreatedAt.Add(time.Minute)
				second.Manifest.CreatedAt = second.Command.IssuedAt.Add(time.Minute)
				switch change {
				case "root":
					second.Root.SHA256 = snapshotHash("changed root")
				case "data":
					second.Data.SHA256 = snapshotHash("changed data")
				case "assignment":
					second.Command.SourceAssignmentID = strings.Repeat("4", 32)
				case "successor":
					second.Command.SourceGeneration++
					second.Command.SourceStartOperationID = strings.Repeat("3", 32)
					second.Command.SourceStartCommandSHA256 = snapshotHash("next start")
					second.Command.SourceAssignmentID = strings.Repeat("4", 32)
					second.Command.StopOperationID = strings.Repeat("5", 32)
					second.Command.ShutdownEvidenceSHA256 = snapshotHash("next stop")
					second.Root.SHA256 = snapshotHash("changed root")
					second.Data.SHA256 = snapshotHash("changed data")
				}
				second.Manifest.Command = second.Command
				second.Manifest.Root.SHA256 = second.Root.SHA256
				second.Manifest.Data.SHA256 = second.Data.SHA256
				deletedID := ""
				if state == "ready_deleted" {
					deletedID = second.Command.SnapshotID
				}
				// Neither capture in isolation may explain a combined refusal.
				for _, record := range []snapshotRecord{first, second} {
					id := record.Command.SnapshotID
					want := RecoverySnapshotReady
					if id == deletedID {
						want = RecoverySnapshotDeleted
					}
					sets, err := repeatedCaptureInventory(t, deletedID, record)
					if err != nil || len(sets) != 1 || sets[id] == nil || sets[id].binding.State != want {
						t.Fatalf("single capture %s, expected %s, got %v, %v", id, want, sets, err)
					}
				}
				sets, err := repeatedCaptureInventory(t, deletedID, first, second)
				if change == "identical" || change == "successor" {
					if err != nil || len(sets) != 2 {
						t.Fatalf("expected two valid captures, got %v, %v", sets, err)
					}
					return
				}
				var refusal *RecoveryInventoryRefusal
				wantPath := snapshotArtifactDirectory + "/" + second.Command.SnapshotID + ".intent.json"
				if sets != nil || !errors.As(err, &refusal) || refusal.Reason != RecoveryRefusalSnapshotRecord || refusal.Path != wantPath {
					t.Fatalf("expected snapshot record refusal at %s, got %v, %#v", wantPath, sets, err)
				}
			})
		}
	}
}
