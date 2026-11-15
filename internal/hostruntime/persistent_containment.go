package hostruntime

import (
	"path/filepath"
	"time"
)

// PersistentContainment attests the launch implementation bound a pinned cgroup
// FD before process creation. Legacy prepared records imply no such ordering.
type PersistentContainment struct {
	Version        int             `json:"version"`
	OperationID    string          `json:"operation_id"`
	CommandSHA256  string          `json:"command_sha256"`
	PreparedSHA256 string          `json:"prepared_sha256"`
	HostBootID     string          `json:"host_boot_id"`
	Helper         ProcessIdentity `json:"helper"`
	Cgroup         ObjectIdentity  `json:"cgroup"`
	Policy         string          `json:"policy"`
	RecordedAt     time.Time       `json:"recorded_at"`
}

func (a PersistentContainment) ValidFor(p PersistentOwnership) bool {
	hash, e := p.SHA256()
	return e == nil && a.Version == 1 && a.OperationID == p.OperationID && a.CommandSHA256 == p.CommandSHA256 && a.PreparedSHA256 == hash && a.HostBootID == p.BootID && a.Helper == p.Helper && a.Cgroup == p.Cgroup && a.Policy == "atomic-cgroupfd-v1" && ownershipTime(a.RecordedAt) && !a.RecordedAt.Before(p.PreparedAtUTC)
}
func (a PersistentContainment) SHA256() string { return snapshotHash(a) }
func readPersistentContainment(workspace string, p PersistentOwnership) (PersistentContainment, error) {
	var a PersistentContainment
	work, dir, e := ownershipDir(workspace, false)
	if e != nil {
		return a, e
	}
	defer work.Close()
	defer dir.Close()
	if e = ownershipRead(dir, p.OperationID+".containment.json", &a); e != nil {
		return a, e
	}
	if !a.ValidFor(p) {
		return a, ErrRecoveryRequired
	}
	return a, nil
}

type coldContainedDrainProof struct {
	Version         int                   `json:"version"`
	CommandSHA256   string                `json:"command_sha256"`
	Prepared        PersistentOwnership   `json:"prepared"`
	Containment     PersistentContainment `json:"containment"`
	KillRequestedAt time.Time             `json:"kill_requested_at"`
	DrainedAt       time.Time             `json:"drained_at"`
}
type coldContainedKill struct {
	Version           int       `json:"version"`
	CommandSHA256     string    `json:"command_sha256"`
	ContainmentSHA256 string    `json:"containment_sha256"`
	RequestedAt       time.Time `json:"requested_at"`
}

func verifyContainedProofRecords(workspace, commandSHA string, proof coldContainedDrainProof) error {
	dir := filepath.Join(workspace, "checkpoint-cold-contained-recovery")
	var empty coldContainedDrainProof
	raw, e := readCheckpointCleanupFile(filepath.Join(dir, "empty.json"))
	if e != nil || decode(raw, &empty) != nil || snapshotHash(empty) != snapshotHash(proof) {
		return ErrRecoveryRequired
	}
	expected := coldContainedKill{1, commandSHA, proof.Containment.SHA256(), proof.KillRequestedAt}
	for _, name := range []string{"kill-request.json", "kill-issued.json"} {
		var k coldContainedKill
		raw, e = readCheckpointCleanupFile(filepath.Join(dir, name))
		if e != nil || decode(raw, &k) != nil || k != expected {
			return ErrRecoveryRequired
		}
	}
	return nil
}
