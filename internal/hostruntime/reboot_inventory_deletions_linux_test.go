//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"golang.org/x/sys/unix"
)

// Deleted-owner adapter tests (CKP-99, CKP-06 slice D1). Every accepted
// closure is written by the production writers: StopAuthorized for the stop
// and PersistentManager.Delete for the delete pair and the storage removal.

const deletedOwnerDeleteID = "99999999999999999999999999999999"

// deletedOwnerFixture is a protected root with one owner whose start (or,
// with restart, whose generation 2 restart) is stopped by StopAuthorized and
// ready to be deleted. It returns the request, the owner and the head.
func deletedOwnerFixture(t *testing.T, restart bool) (RecoveryInventoryRequest, string, string) {
	t.Helper()
	return deletedOwnerFixtureWith(t, restart, false)
}

// deletedOwnerFixtureWith optionally adds an unrelated running peer
// (collectionPeer) as the second owner.
func deletedOwnerFixtureWith(t *testing.T, restart, peer bool) (RecoveryInventoryRequest, string, string) {
	t.Helper()
	return deletedOwnerFixtureRunning(t, restart, peer, nil)
}

// deletedOwnerFixtureRunning runs running, when set, while the head is still
// running, before its authorized stop (CKP-06 D2: the guest file and exec
// retention writers run on a running owner).
func deletedOwnerFixtureRunning(t *testing.T, restart, peer bool, running func(q RecoveryInventoryRequest, owner, head string)) (RecoveryInventoryRequest, string, string) {
	t.Helper()
	q, add := inventoryFixture(t)
	owner := strings.Repeat("a", 32)
	original := add(owner, owner, 65536)
	q.Owners = []RecoveryOwnerClaim{{owner, strings.Repeat("d", 32), strings.Repeat("e", 32)}}
	if peer {
		add(collectionPeer, collectionPeer, 65537)
		q.Owners = append(q.Owners, RecoveryOwnerClaim{collectionPeer, strings.Repeat("1", 32), strings.Repeat("2", 32)})
	}
	head := owner
	if restart {
		head = strings.Repeat("b", 32)
		add(owner, head, 65536)
		root := q.FleetProfile.Workspace
		base := "fleet/" + owner + "/"
		var started PersistentStatus
		raw, e := os.ReadFile(filepath.Join(root, base, "persistent", owner+".started.json"))
		if e != nil || json.Unmarshal(raw, &started) != nil {
			t.Fatal(e)
		}
		inventoryJSON(t, root, base+"persistent/"+owner+".stop-intent.json", started)
		inventoryJSON(t, root, base+"persistent/"+owner+".stopped.json", stoppedObservation(started))
		hash := sha256.Sum256([]byte("retained-disk"))
		record := restartRecord{Version: 1, Scope: "persistent_linux_restart", Spec: RestartSpec{OperationID: head, CommandSHA256: original.CommandSHA256, PreviousOperationID: owner, PreviousCommandSHA256: original.CommandSHA256, DiskOwnerOperationID: owner, Generation: 2}, ProfileSHA256: original.ProfileSHA256, RuntimeProfile: q.FleetProfile.RuntimeProfile, RuntimeProfileSHA256: q.FleetProfile.RuntimeProfileSHA256, Root: retainedDiskSeal{SHA256: hex.EncodeToString(hash[:]), Bytes: 13, Device: original.RootDisk.Device, Inode: original.RootDisk.Inode}, Data: retainedDiskSeal{SHA256: hex.EncodeToString(hash[:]), Bytes: 13, Device: original.DataDisk.Device, Inode: original.DataDisk.Inode}, PreparedAt: started.StartedAt.Add(2 * time.Minute)}
		for _, suffix := range []string{".intent.json", ".prepared.json", ".launch.json", ".successor.json", ".retired.json"} {
			id := head
			if suffix == ".successor.json" || suffix == ".retired.json" {
				id = owner
			}
			inventoryJSON(t, root, base+"persistent-lineage/"+id+suffix, record)
		}
		if e = os.RemoveAll(filepath.Join(root, base, "persistent-disks", owner)); e != nil {
			t.Fatal(e)
		}
	}
	if running != nil {
		running(q, owner, head)
	}
	if _, e := stopAuthorizedInFixture(t, filepath.Join(q.FleetProfile.Workspace, "fleet", owner), head, "graceful"); e != nil {
		t.Fatal("authorized stop", e)
	}
	if _, e := InspectRecoveryInventory(context.Background(), q); e != nil {
		t.Fatal("stopped fixture refused", e)
	}
	return q, owner, head
}

// deleteInFixture runs the production delete of head through a manager of
// the owner's exact derived profile.
func deleteInFixture(t *testing.T, q RecoveryInventoryRequest, owner, head string) (DeleteReceipt, error) {
	t.Helper()
	derived := q.FleetProfile
	derived.Workspace = filepath.Join(q.FleetProfile.Workspace, "fleet", owner)
	derived.UID, derived.GID = 65536, 65536
	derived.PersistentNetworkMode = inventoryFixtureNetworkMode()
	var stopped PersistentStatus
	raw, e := os.ReadFile(filepath.Join(derived.Workspace, "persistent", head+".stopped.json"))
	if e != nil || json.Unmarshal(raw, &stopped) != nil {
		t.Fatal("stopped fixture", e)
	}
	m := &PersistentManager{ctx: context.Background(), p: derived}
	return m.Delete(context.Background(), head, stopped.CommandSHA256, deletedOwnerDeleteID)
}

func deletedOwnerGraph(t *testing.T, q RecoveryInventoryRequest) (RecoveryGraph, map[string]RecoveryGraphNode, map[string]bool) {
	t.Helper()
	g, e := InspectRecoveryInventory(context.Background(), q)
	if e != nil || !g.Valid() {
		t.Fatal("deleted owner refused", e)
	}
	nodes := map[string]RecoveryGraphNode{}
	for _, n := range g.Nodes {
		nodes[n.Path] = n
	}
	edges := map[string]bool{}
	for _, edge := range g.Edges {
		edges[edge.Kind+" "+edge.From+" "+edge.To] = true
	}
	return g, nodes, edges
}

// TestRebootInventoryDeletedOwnerClosures accepts the closure of each
// completed delete: a single start, a restarted machine deleted through its
// head (H != O), and a restricted owner whose pool records stay bound.
func TestRebootInventoryDeletedOwnerClosures(t *testing.T) {
	for _, c := range []struct {
		name                string
		restart, restricted bool
	}{{"single", false, false}, {"restarted-head", true, false}, {"restricted", false, true}} {
		t.Run(c.name, func(t *testing.T) {
			if c.restricted {
				inventoryFixtureRestricted = true
				t.Cleanup(func() { inventoryFixtureRestricted = false })
			}
			q, owner, head := deletedOwnerFixture(t, c.restart)
			receipt, e := deleteInFixture(t, q, owner, head)
			if e != nil || !receipt.Valid() || receipt.OriginalOperationID != head {
				t.Fatal("delete", e)
			}
			root := q.FleetProfile.Workspace
			base := "fleet/" + owner + "/"
			intentRaw, e1 := os.ReadFile(filepath.Join(root, RebootDeletedOwnerRecordPath(owner, head, "intent")))
			receiptRaw, e2 := os.ReadFile(filepath.Join(root, RebootDeletedOwnerRecordPath(owner, head, "receipt")))
			canonical, _ := json.Marshal(receipt)
			if e1 != nil || e2 != nil || string(intentRaw) != string(receiptRaw) || string(receiptRaw) != string(canonical) {
				t.Fatal("writer pair is not byte-equal canonical", e1, e2)
			}
			entries, _ := os.ReadDir(filepath.Join(root, base, "persistent-disks"))
			if len(entries) != 0 {
				t.Fatal("delete left storage", entries)
			}
			g, nodes, edges := deletedOwnerGraph(t, q)
			sum := sha256.Sum256(receiptRaw)
			digest := hex.EncodeToString(sum[:])
			for phase, kind := range map[string]string{"intent": "intent", "receipt": "result"} {
				n := nodes[RebootDeletedOwnerRecordPath(owner, head, phase)]
				if n.Kind != kind || n.OwnerOperationID != owner || n.UID != 0 || n.Mode != 0600 || n.ContentSHA256 != digest {
					t.Fatalf("%s node %#v", phase, n)
				}
			}
			if !edges["command_parent "+RebootDeletedOwnerRecordPath(owner, head, "intent")+" fleet/"+head+".json"] || !edges["command_parent "+RebootDeletedOwnerRecordPath(owner, head, "receipt")+" "+RebootDeletedOwnerRecordPath(owner, head, "intent")] {
				t.Fatal("delete edges missing")
			}
			for path := range nodes {
				if strings.HasPrefix(path, base+"persistent-disks/") {
					t.Fatal("removed storage inventoried", path)
				}
			}
			b := RebootDeletedOwnerBinding{OwnerOperationID: owner, HeadOperationID: head, DeleteOperationID: deletedOwnerDeleteID, CommandSHA256: receipt.CommandSHA256, ReceiptSHA256: digest}
			if !RebootDeletedOwnerBound(g, b) {
				t.Fatal("graph does not bind the completed delete")
			}
			again, e := InspectRecoveryInventory(context.Background(), q)
			if e != nil || again.SHA256() != g.SHA256() {
				t.Fatal("read-only replay differs", e)
			}
		})
	}
}

func requireDeletionRefusal(t *testing.T, q RecoveryInventoryRequest, reason, path string) {
	t.Helper()
	before := deletedOwnerTree(t, q.FleetProfile.Workspace)
	requireShutdownRefusal(t, q, reason, path)
	if after := deletedOwnerTree(t, q.FleetProfile.Workspace); after != before {
		t.Fatal("refused inspection changed the root")
	}
}

// deletedOwnerTree hashes every name, mode and content under root.
func deletedOwnerTree(t *testing.T, root string) string {
	t.Helper()
	h := sha256.New()
	e := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		h.Write([]byte(path + "\x00" + info.Mode().String() + "\x00"))
		if info.Mode().IsRegular() {
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			h.Write(raw)
		}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// TestRebootInventoryRefusesUnfinishedOrSubstitutedDeletions applies each
// row of design §1.3 to a closure first proven accepted.
func TestRebootInventoryRefusesUnfinishedOrSubstitutedDeletions(t *testing.T) {
	type tamper struct {
		name    string
		restart bool
		apply   func(t *testing.T, root, owner, head string) (reason, path string)
	}
	family := func(owner string) string { return "fleet/" + owner + "/" + persistentDeletionFamily }
	record := func(owner, head, phase string) string { return RebootDeletedOwnerRecordPath(owner, head, phase) }
	read := func(t *testing.T, root, name string) DeleteReceipt {
		var r DeleteReceipt
		raw, e := os.ReadFile(filepath.Join(root, name))
		if e != nil || json.Unmarshal(raw, &r) != nil {
			t.Fatal(e)
		}
		return r
	}
	both := func(t *testing.T, root, owner, head string, change func(*DeleteReceipt)) {
		r := read(t, root, record(owner, head, "receipt"))
		change(&r)
		inventoryJSON(t, root, record(owner, head, "intent"), r)
		inventoryJSON(t, root, record(owner, head, "receipt"), r)
	}
	write := func(t *testing.T, root, name string, raw []byte, mode os.FileMode) {
		if e := os.WriteFile(filepath.Join(root, name), raw, mode); e != nil {
			t.Fatal(e)
		}
		if e := os.Chmod(filepath.Join(root, name), mode); e != nil {
			t.Fatal(e)
		}
	}
	remove := func(t *testing.T, root, name string) {
		if e := os.Remove(filepath.Join(root, name)); e != nil {
			t.Fatal(e)
		}
	}
	// field changes one receipt field in both records. A record that is not
	// a valid receipt refuses at the intent, which is read first; a valid
	// one naming another command, profile or time refuses at the receipt.
	field := func(name, phase string, change func(*DeleteReceipt)) tamper {
		return tamper{"field/" + name, false, func(t *testing.T, root, owner, head string) (string, string) {
			both(t, root, owner, head, change)
			return RecoveryRefusalDeletionRecord, record(owner, head, phase)
		}}
	}
	cases := []tamper{
		{"empty-directory", false, func(t *testing.T, root, owner, head string) (string, string) {
			remove(t, root, record(owner, head, "intent"))
			remove(t, root, record(owner, head, "receipt"))
			return RecoveryRefusalUnfinishedDeletion, family(owner)
		}},
		{"intent-only", false, func(t *testing.T, root, owner, head string) (string, string) {
			remove(t, root, record(owner, head, "receipt"))
			return RecoveryRefusalUnfinishedDeletion, record(owner, head, "intent")
		}},
		{"intent-only-storage-present", false, func(t *testing.T, root, owner, head string) (string, string) {
			remove(t, root, record(owner, head, "receipt"))
			if e := os.MkdirAll(filepath.Join(root, "fleet", owner, "persistent-disks", head), 0700); e != nil {
				t.Fatal(e)
			}
			return RecoveryRefusalUnfinishedDeletion, record(owner, head, "intent")
		}},
		{"poisoned-intent", false, func(t *testing.T, root, owner, head string) (string, string) {
			remove(t, root, record(owner, head, "receipt"))
			write(t, root, record(owner, head, "intent"), nil, 0600)
			return RecoveryRefusalUnfinishedDeletion, record(owner, head, "intent")
		}},
		{"poisoned-receipt", false, func(t *testing.T, root, owner, head string) (string, string) {
			write(t, root, record(owner, head, "receipt"), nil, 0600)
			return RecoveryRefusalUnfinishedDeletion, record(owner, head, "receipt")
		}},
		{"torn-receipt", false, func(t *testing.T, root, owner, head string) (string, string) {
			raw, _ := os.ReadFile(filepath.Join(root, record(owner, head, "receipt")))
			write(t, root, record(owner, head, "receipt"), raw[:len(raw)/2], 0600)
			return RecoveryRefusalUnfinishedDeletion, record(owner, head, "receipt")
		}},
		{"receipt-without-intent", false, func(t *testing.T, root, owner, head string) (string, string) {
			remove(t, root, record(owner, head, "intent"))
			return RecoveryRefusalDeletionRecord, record(owner, head, "receipt")
		}},
		{"receipt-differs", false, func(t *testing.T, root, owner, head string) (string, string) {
			r := read(t, root, record(owner, head, "receipt"))
			r.DeletedAt = r.DeletedAt.Add(time.Second)
			inventoryJSON(t, root, record(owner, head, "receipt"), r)
			return RecoveryRefusalDeletionRecord, record(owner, head, "receipt")
		}},
		{"intent-differs", false, func(t *testing.T, root, owner, head string) (string, string) {
			r := read(t, root, record(owner, head, "intent"))
			r.DeletedAt = r.DeletedAt.Add(time.Second)
			inventoryJSON(t, root, record(owner, head, "intent"), r)
			return RecoveryRefusalDeletionRecord, record(owner, head, "receipt")
		}},
		{"noncanonical-receipt", false, func(t *testing.T, root, owner, head string) (string, string) {
			raw, _ := json.MarshalIndent(read(t, root, record(owner, head, "receipt")), "", " ")
			write(t, root, record(owner, head, "receipt"), raw, 0600)
			return RecoveryRefusalDeletionRecord, record(owner, head, "receipt")
		}},
		{"noncanonical-pair", false, func(t *testing.T, root, owner, head string) (string, string) {
			raw, _ := json.MarshalIndent(read(t, root, record(owner, head, "receipt")), "", " ")
			write(t, root, record(owner, head, "intent"), raw, 0600)
			write(t, root, record(owner, head, "receipt"), raw, 0600)
			return RecoveryRefusalDeletionRecord, record(owner, head, "intent")
		}},
		{"second-pair", false, func(t *testing.T, root, owner, head string) (string, string) {
			r := read(t, root, record(owner, head, "receipt"))
			other := strings.Repeat("8", 32)
			r.OriginalOperationID = other
			inventoryJSON(t, root, record(owner, other, "intent"), r)
			inventoryJSON(t, root, record(owner, other, "receipt"), r)
			return RecoveryRefusalDeletionRecord, family(owner)
		}},
		{"pair-for-another-operation", false, func(t *testing.T, root, owner, head string) (string, string) {
			r := read(t, root, record(owner, head, "receipt"))
			other := strings.Repeat("8", 32)
			r.OriginalOperationID = other
			remove(t, root, record(owner, head, "intent"))
			remove(t, root, record(owner, head, "receipt"))
			inventoryJSON(t, root, record(owner, other, "intent"), r)
			inventoryJSON(t, root, record(owner, other, "receipt"), r)
			return RecoveryRefusalDeletionRecord, record(owner, other, "receipt")
		}},
		{"misnamed-pair", false, func(t *testing.T, root, owner, head string) (string, string) {
			other := strings.Repeat("8", 32)
			for _, phase := range []string{"intent", "receipt"} {
				if e := os.Rename(filepath.Join(root, record(owner, head, phase)), filepath.Join(root, record(owner, other, phase))); e != nil {
					t.Fatal(e)
				}
			}
			return RecoveryRefusalDeletionRecord, record(owner, other, "intent")
		}},
		{"unknown-name", false, func(t *testing.T, root, owner, head string) (string, string) {
			write(t, root, family(owner)+"/"+head+".extra.json", []byte("{}"), 0600)
			return RecoveryRefusalDeletionRecord, family(owner) + "/" + head + ".extra.json"
		}},
		{"non-operation-name", false, func(t *testing.T, root, owner, head string) (string, string) {
			write(t, root, family(owner)+"/not-an-operation.intent.json", []byte("{}"), 0600)
			return RecoveryRefusalDeletionRecord, family(owner) + "/not-an-operation.intent.json"
		}},
		{"nested-directory", false, func(t *testing.T, root, owner, head string) (string, string) {
			if e := os.Mkdir(filepath.Join(root, family(owner), "nested"), 0700); e != nil {
				t.Fatal(e)
			}
			return RecoveryRefusalDeletionRecord, family(owner) + "/nested"
		}},
		{"record-mode", false, func(t *testing.T, root, owner, head string) (string, string) {
			if e := os.Chmod(filepath.Join(root, record(owner, head, "receipt")), 0640); e != nil {
				t.Fatal(e)
			}
			return RecoveryRefusalDeletionRecord, record(owner, head, "receipt")
		}},
		{"record-owner", false, func(t *testing.T, root, owner, head string) (string, string) {
			if e := os.Chown(filepath.Join(root, record(owner, head, "intent")), 65536, 0); e != nil {
				t.Fatal(e)
			}
			return RecoveryRefusalDeletionRecord, record(owner, head, "intent")
		}},
		{"directory-mode", false, func(t *testing.T, root, owner, head string) (string, string) {
			if e := os.Chmod(filepath.Join(root, family(owner)), 0750); e != nil {
				t.Fatal(e)
			}
			return RecoveryRefusalDeletionRecord, family(owner)
		}},
		{"directory-owner", false, func(t *testing.T, root, owner, head string) (string, string) {
			if e := os.Chown(filepath.Join(root, family(owner)), 65536, 0); e != nil {
				t.Fatal(e)
			}
			return RecoveryRefusalDeletionRecord, family(owner)
		}},
		{"directory-group", false, func(t *testing.T, root, owner, head string) (string, string) {
			if e := os.Chown(filepath.Join(root, family(owner)), 0, 4242); e != nil {
				t.Fatal(e)
			}
			return RecoveryRefusalDeletionRecord, family(owner)
		}},
		{"oversized-record", false, func(t *testing.T, root, owner, head string) (string, string) {
			raw, _ := os.ReadFile(filepath.Join(root, record(owner, head, "receipt")))
			raw = append(raw, []byte(strings.Repeat(" ", deletionRecordBound))...)
			write(t, root, record(owner, head, "receipt"), raw, 0600)
			return RecoveryRefusalDeletionRecord, record(owner, head, "receipt")
		}},
		field("command", "receipt", func(r *DeleteReceipt) { r.CommandSHA256 = strings.Repeat("c", 64) }),
		field("profile", "receipt", func(r *DeleteReceipt) { r.ProfileSHA256 = strings.Repeat("c", 64) }),
		field("version", "intent", func(r *DeleteReceipt) { r.Version = 2 }),
		field("scope", "intent", func(r *DeleteReceipt) { r.Scope = "persistent_linux_cleanup" }),
		field("disks-removed", "intent", func(r *DeleteReceipt) { r.DisksRemoved = false }),
		field("delete-is-owner", "receipt", func(r *DeleteReceipt) { r.DeleteOperationID = strings.Repeat("a", 32) }),
		field("deleted-before-stop", "receipt", func(r *DeleteReceipt) { r.DeletedAt = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) }),
		{"delete-is-a-route", true, func(t *testing.T, root, owner, head string) (string, string) {
			both(t, root, owner, head, func(r *DeleteReceipt) { r.DeleteOperationID = owner })
			return RecoveryRefusalDeletionRecord, record(owner, head, "receipt")
		}},
		{"delete-is-the-head", true, func(t *testing.T, root, owner, head string) (string, string) {
			both(t, root, owner, head, func(r *DeleteReceipt) { r.DeleteOperationID = head })
			return RecoveryRefusalDeletionRecord, record(owner, head, "receipt")
		}},
		{"head-consumed-by-successor", true, func(t *testing.T, root, owner, head string) (string, string) {
			// The pair rekeyed to the restarted predecessor: the writer
			// refuses a head that a restart consumed.
			for _, phase := range []string{"intent", "receipt"} {
				remove(t, root, record(owner, head, phase))
			}
			var stopped PersistentStatus
			raw, _ := os.ReadFile(filepath.Join(root, "fleet", owner, "persistent", owner+".stopped.json"))
			json.Unmarshal(raw, &stopped)
			r := DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: owner, CommandSHA256: stopped.CommandSHA256, DeleteOperationID: deletedOwnerDeleteID, ProfileSHA256: stopped.ProfileSHA256, DeletedAt: time.Now().UTC(), RuntimeStopped: true, DisksRemoved: true}
			inventoryJSON(t, root, record(owner, owner, "intent"), r)
			inventoryJSON(t, root, record(owner, owner, "receipt"), r)
			return RecoveryRefusalDeletionRecord, record(owner, owner, "receipt")
		}},
		{"head-stop-missing", true, func(t *testing.T, root, owner, head string) (string, string) {
			// The restarted predecessor's stop is a member's stop.
			for _, name := range []string{owner + ".stopped.json", owner + ".stop-intent.json"} {
				remove(t, root, "fleet/"+owner+"/persistent/"+name)
			}
			return RecoveryRefusalDeletionRecord, record(owner, head, "receipt")
		}},
		{"storage-remains-directory", false, func(t *testing.T, root, owner, head string) (string, string) {
			if e := os.Mkdir(filepath.Join(root, "fleet", owner, "persistent-disks", head), 0700); e != nil {
				t.Fatal(e)
			}
			return RecoveryRefusalDeletedOwnerStorageRemains, "fleet/" + owner + "/persistent-disks/" + head
		}},
		{"storage-remains-file", false, func(t *testing.T, root, owner, head string) (string, string) {
			write(t, root, "fleet/"+owner+"/persistent-disks/stray.json", []byte("{}"), 0600)
			return RecoveryRefusalDeletedOwnerStorageRemains, "fleet/" + owner + "/persistent-disks/stray.json"
		}},
		{"storage-remains-special", false, func(t *testing.T, root, owner, head string) (string, string) {
			// A socket: the walk captures sockets and character devices.
			fd, e := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
			if e != nil {
				t.Fatal(e)
			}
			defer unix.Close(fd)
			if e = unix.Bind(fd, &unix.SockaddrUnix{Name: filepath.Join(root, "fleet", owner, "persistent-disks", "s")}); e != nil {
				t.Fatal(e)
			}
			return RecoveryRefusalDeletedOwnerStorageRemains, "fleet/" + owner + "/persistent-disks/s"
		}},
		{"ordinary-cleanup-beside", false, func(t *testing.T, root, owner, head string) (string, string) {
			if e := os.Mkdir(filepath.Join(root, "fleet", owner, OrdinaryResumeCleanupFamily), 0700); e != nil {
				t.Fatal(e)
			}
			return RecoveryRefusalDeletionRecord, "fleet/" + owner + "/" + OrdinaryResumeCleanupFamily
		}},
		{"checkpoint-history-beside", false, func(t *testing.T, root, owner, head string) (string, string) {
			if e := os.Mkdir(filepath.Join(root, "fleet", owner, "persistent-checkpoints"), 0700); e != nil {
				t.Fatal(e)
			}
			return RecoveryRefusalDeletedOwnerHistory, "fleet/" + owner + "/persistent-checkpoints"
		}},
		// guest-files and exec-retirement are admitted since CKP-06 D2
		// (reboot_inventory_deleted_families_linux_test.go); dead-owner
		// recovery history is still outside the allowlist.
		{"recovery-history-beside", false, func(t *testing.T, root, owner, head string) (string, string) {
			if e := os.Mkdir(filepath.Join(root, "fleet", owner, persistentRecoveryFamily), 0700); e != nil {
				t.Fatal(e)
			}
			return RecoveryRefusalDeletedOwnerHistory, "fleet/" + owner + "/" + persistentRecoveryFamily
		}},
		{"restore-marker-beside", false, func(t *testing.T, root, owner, head string) (string, string) {
			write(t, root, "fleet/"+owner+"/"+restoreMarkerName, []byte("{}"), 0600)
			return RecoveryRefusalDeletedOwnerHistory, "fleet/" + owner + "/" + restoreMarkerName
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			q, owner, head := deletedOwnerFixture(t, c.restart)
			if _, e := deleteInFixture(t, q, owner, head); e != nil {
				t.Fatal("delete", e)
			}
			deletedOwnerGraph(t, q)
			reason, path := c.apply(t, q.FleetProfile.Workspace, owner, head)
			requireDeletionRefusal(t, q, reason, path)
		})
	}
}

// TestRebootInventoryDeleteCrashRows kills the production Delete before each
// durable operation, for a single start and for a restarted machine, and
// inspects the root. The verdicts must run, in order: accepted as an
// ordinary stopped owner while no persistent-deletions directory exists,
// then unfinished_deletion, then accepted as deleted once the receipt holds
// its bytes (a kill before its fsync leaves the full record in the page
// cache, one outcome of that power loss; the other, an empty file, is the
// unfinished row before it). Every kill point is reached.
func TestRebootInventoryDeleteCrashRows(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(map[bool]string{false: "single", true: "restarted"}[restart], func(t *testing.T) {
			runDeleteCrashRows(t, func(t *testing.T) (RecoveryInventoryRequest, string, string) {
				return deletedOwnerFixture(t, restart)
			})
		})
	}
}

// runDeleteCrashRows is the kill matrix of TestRebootInventoryDeleteCrashRows
// over the stopped owners build returns (CKP-06 D1, reused by D2).
func runDeleteCrashRows(t *testing.T, build func(t *testing.T) (RecoveryInventoryRequest, string, string)) {
	t.Helper()
	errKilled := errors.New("killed")
	t.Cleanup(func() { durableHook = nil })
	var ops []durableOp
	run := func(kill int) (string, error) {
		q, owner, head := build(t)
		seen := 0
		durableHook = func(op durableOp) error {
			if op.Done {
				return nil
			}
			if kill >= 0 && seen >= kill {
				seen++
				return errKilled
			}
			seen++
			if kill < 0 {
				ops = append(ops, op)
			}
			return nil
		}
		_, err := deleteInFixture(t, q, owner, head)
		durableHook = nil
		g, inspectErr := InspectRecoveryInventory(context.Background(), q)
		var refusal *RecoveryInventoryRefusal
		switch {
		case inspectErr == nil && !deletedOwnerHasNodes(g, owner):
			return "ordinary", err
		case inspectErr == nil:
			return "deleted", err
		case errors.As(inspectErr, &refusal) && refusal.Reason == RecoveryRefusalUnfinishedDeletion:
			return "unfinished", err
		}
		t.Fatalf("kill %d: unexpected verdict %v", kill, inspectErr)
		return "", err
	}
	if verdict, err := run(-1); err != nil || verdict != "deleted" {
		t.Fatal("unkilled delete", verdict, err)
	}
	total := len(ops)
	order := map[string]int{"ordinary": 0, "unfinished": 1, "deleted": 2}
	last, seen := 0, map[string]bool{}
	for kill := 0; kill <= total; kill++ {
		verdict, err := run(kill)
		if kill < total && !errors.Is(err, errKilled) {
			t.Fatalf("kill %d not observed by the writer: %v", kill, err)
		}
		if order[verdict] < last {
			t.Fatalf("kill %d (%+v): verdict %s after a later one", kill, ops[min(kill, total-1)], verdict)
		}
		last = order[verdict]
		seen[verdict] = true
	}
	if !seen["unfinished"] || !seen["deleted"] {
		t.Fatalf("verdicts %v over %d kill points", seen, total)
	}
}

func deletedOwnerHasNodes(g RecoveryGraph, owner string) bool {
	paths := map[string]bool{}
	for _, n := range g.Nodes {
		paths[n.Path] = true
	}
	return RebootDeletedOwnerHasRecords(owner, paths)
}

// rebootDeletedCollectionFixtureFor builds a version 2 DeletedOwner
// collection execution for owners[0] of an already built root holding its
// completed delete. No retirement exists: the completed deletion is the
// authority, bound by its raw receipt digest to the graph's records.
func rebootDeletedCollectionFixtureFor(t *testing.T, q RecoveryInventoryRequest, head string) rebootCollectionFixture {
	t.Helper()
	g, e := InspectRecoveryInventory(context.Background(), q)
	if e != nil {
		t.Fatal(e)
	}
	owner := q.Owners[0].OwnerOperationID
	var digest, command string
	for _, n := range g.Nodes {
		if n.Path == RebootDeletedOwnerRecordPath(owner, head, "receipt") {
			digest = n.ContentSHA256
		}
		if n.Route != nil && n.Route.OperationID == head {
			command = n.Route.CommandSHA256
		}
	}
	binding := RebootDeletedOwnerBinding{OwnerOperationID: owner, HeadOperationID: head, DeleteOperationID: deletedOwnerDeleteID, CommandSHA256: command, ReceiptSHA256: digest}
	now := time.Now().UTC()
	current := q.OldGeneration
	current.BootID = "11234567-89ab-cdef-0123-456789abcdef"
	observation := GenerationObservation{Version: 1, Scope: "generation_observation", Generation: current, SHA256: current.hash()}
	project, machine := q.Owners[0].ProjectID, q.Owners[0].MachineID
	_, owners, operations := collectionSelected(g, project, machine)
	registration := RecoveryRootRegistration{Version: 1, RegistrationID: strings.Repeat("3", 32), NodeID: q.NodeID, OldGeneration: q.OldGeneration, CurrentGeneration: current, OldGenerationSHA256: q.OldGeneration.hash(), CurrentGenerationSHA256: current.hash(), Root: q.Root, RootDescriptorSHA256: q.Root.SHA256(), GraphSHA256: g.SHA256(), IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute)}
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
	c := RebootCollectionCommand{Version: 2, OperationID: strings.Repeat("4", 32), ProjectID: project, MachineID: machine, SelectedOwnerIDs: owners, SelectedOperationIDs: operations, OwnerSubgraphSHA256: RebootCollectionOwnerSubgraphSHA256(g, project, machine), Registration: registration, RegistrationSHA256: registration.SHA256(), Reservations: RebootCollectionReservations{Checkpoints: []RebootCollectionCheckpointHold{}, ResumeCopies: []RebootCollectionCopyHold{}}, IssuedAt: now, StorageLossAcknowledged: true, DeletedOwner: &binding}
	if !c.ValidFor(g) {
		t.Fatal("invalid deleted collection fixture")
	}
	authority := RebootCollectionAuthority{Version: 1, OperationID: c.OperationID, CommandSHA256: c.SHA256For(g)}
	grant, e := signer.SignCheckpoint(executiongrant.RebootCollectionScope, authority.SHA256(), q.NodeID, current.hash(), c.OperationID, now, now.Add(executiongrant.RebootCollectionMaxLifetime))
	if e != nil {
		t.Fatal(e)
	}
	in := RebootCollectionExecution{Command: c, Graph: g, Authority: authority, Grant: grant}
	if !in.Valid() {
		t.Fatal("invalid deleted execution fixture")
	}
	return rebootCollectionFixture{Policy: policy, Execution: in, Observation: observation, Request: q, Proc: "/proc", PrivateKey: key}
}

// rebootDeletedCollectionV2Fixture is a deleted owner (collectionOwner)
// beside a live peer, with its DeletedOwner collection execution.
func rebootDeletedCollectionV2Fixture(t *testing.T, restart bool) rebootCollectionFixture {
	t.Helper()
	q, owner, head := deletedOwnerFixtureWith(t, restart, true)
	if owner != collectionOwner {
		t.Fatal("fixture owner differs from the collection selection")
	}
	if _, e := deleteInFixture(t, q, owner, head); e != nil {
		t.Fatal("delete", e)
	}
	c := rebootDeletedCollectionFixtureFor(t, q, head)
	if _, err := os.Lstat(rebootCollectionRegistry(c)); !os.IsNotExist(err) {
		t.Fatal("registry entry exists before the deleted collection", err)
	}
	return c
}

func hjRebootCollectionDeleted(t *testing.T) *hjFixture {
	return hjRebootCollectionFrom(t, rebootDeletedCollectionV2Fixture(t, false))
}

// TestRebootCollectionRemovesDeletedOwner registers a root holding a deleted
// owner and a live peer, and runs the real typed collection executor with
// DeletedOwner authority: it creates the root fence (no retirement ever
// did), removes exactly the deleted owner's records, routes and directory,
// replays its receipt, and leaves the peer inventoriable byte for byte.
func TestRebootCollectionRemovesDeletedOwner(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(map[bool]string{false: "head-is-owner", true: "head-is-restart"}[restart], func(t *testing.T) {
			f := rebootDeletedCollectionV2Fixture(t, restart)
			deleted := 0
			for _, n := range f.Execution.Graph.Nodes {
				if strings.HasPrefix(n.Path, "fleet/"+collectionOwner+"/"+persistentDeletionFamily+"/") {
					deleted++
				}
			}
			if deleted != 2 {
				t.Fatal("delete pair not registered", deleted)
			}
			result, e := f.run(nil)
			if e != nil {
				t.Fatal("collect", e)
			}
			f.assertCollected(t, result)
			for _, route := range f.Execution.Command.SelectedOperationIDs {
				if _, e := os.Lstat(filepath.Join(f.root(), "fleet", route+".json")); !os.IsNotExist(e) {
					t.Fatal("route remains", route, e)
				}
			}
			again, e := f.run(nil)
			if e != nil || again.CommandSHA256 != result.CommandSHA256 || again.IntentSHA256 != result.IntentSHA256 {
				t.Fatal("receipt replay differs", e)
			}
		})
	}
}

// TestRebootDeletedCollectionBindsItsOwnMachine isolates three checks that a
// single-owner fixture cannot reach, each behind an earlier machine check
// (review of #821, surviving mutants G16, G19 and G20):
//
//   - G16: a version 2 command whose DeletedOwner binding is a registered,
//     bound delete of one machine is invalid for any other machine of the
//     graph, here the live peer, although every other rule then holds;
//   - G19: the executor refuses a second registry collect intent that names
//     another machine but the same deleted owner or the same deletion;
//   - G20: the never-retired proof refuses a retirement journal that names
//     another machine but selects the deleted owner.
func TestRebootDeletedCollectionBindsItsOwnMachine(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("registry journals are root-owned")
	}
	f := rebootDeletedCollectionV2Fixture(t, false)
	c, g := f.Execution.Command, f.Execution.Graph
	b := *c.DeletedOwner
	// G16: the peer's machine with the deleted owner's binding.
	peerProject, peerMachine := strings.Repeat("1", 32), strings.Repeat("2", 32)
	_, owners, operations := collectionSelected(g, peerProject, peerMachine)
	subgraph := RebootCollectionOwnerSubgraphSHA256(g, peerProject, peerMachine)
	if len(owners) != 1 || owners[0] != collectionPeer || subgraph == "" || !RebootDeletedOwnerBound(g, b) {
		t.Fatal("peer selection fixture", owners, subgraph)
	}
	peer := c
	peer.ProjectID, peer.MachineID, peer.SelectedOwnerIDs, peer.SelectedOperationIDs, peer.OwnerSubgraphSHA256 = peerProject, peerMachine, owners, operations, subgraph
	peer.DeletedOwner = &b
	if peer.ValidFor(g) {
		t.Fatal("deleted-owner binding of one machine collects another machine")
	}
	registry := func(t *testing.T) int {
		t.Helper()
		dir := filepath.Join(t.TempDir(), "registry")
		if e := os.Mkdir(dir, 0700); e != nil {
			t.Fatal(e)
		}
		fd, e := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { unix.Close(fd) })
		return fd
	}
	// G19: another machine's collect intent with this owner or this deletion.
	otherMachine := strings.Repeat("6", 32)
	for name, want := range map[string]error{
		"same owner":    ErrRecoveryRequired,
		"same deletion": ErrRecoveryRequired,
		"unrelated":     nil,
	} {
		t.Run("registry "+name, func(t *testing.T) {
			dirfd := registry(t)
			other := c
			other.OperationID, other.MachineID = strings.Repeat("5", 32), otherMachine
			ob := b
			if name != "same owner" {
				ob.OwnerOperationID = strings.Repeat("8", 32)
			}
			if name != "same deletion" {
				ob.DeleteOperationID = strings.Repeat("7", 32)
			}
			other.DeletedOwner = &ob
			if e := writeRebootJournal(dirfd, other.OperationID+".collect-intent.json", rebootCollectionIntent{Version: 1, Command: other}); e != nil {
				t.Fatal(e)
			}
			if e := rebootCollectionJournalInventory(dirfd, c); !errors.Is(e, want) || (want == nil && e != nil) {
				t.Fatalf("journal inventory err=%v, want %v", e, want)
			}
		})
	}
	// G20: a retirement of another machine that selected the deleted owner.
	for name, want := range map[string]error{
		"owner selected":     ErrRecoveryRequired,
		"owner not selected": nil,
	} {
		t.Run("retirement "+name, func(t *testing.T) {
			dirfd := registry(t)
			selected := b.OwnerOperationID
			if want == nil {
				selected = strings.Repeat("8", 32)
			}
			retirement := RebootRetirementCommand{Version: 1, OperationID: strings.Repeat("7", 32), ProjectID: c.ProjectID, MachineID: otherMachine, SelectedOwnerIDs: []string{selected}, SelectedOperationIDs: []string{selected}, Registration: c.Registration, RegistrationSHA256: c.RegistrationSHA256, IssuedAt: c.IssuedAt, ProcessStateLossAcknowledged: true}
			if e := writeRebootJournal(dirfd, retirement.OperationID+".intent.json", rebootRetirementIntent{Version: 1, Command: retirement}); e != nil {
				t.Fatal(e)
			}
			if e := rebootCollectionCleanedProof(dirfd, c); !errors.Is(e, want) || (want == nil && e != nil) {
				t.Fatalf("never-retired proof err=%v, want %v", e, want)
			}
		})
	}
}
