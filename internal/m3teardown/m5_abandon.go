package m3teardown

// The r4 abandon mode (runbook "M-A. Abandon teardown of the W3c-stuck
// installation"). W3c stopped at F.4 with a state REV_S cannot settle: the
// retirement bab47c9f… is admitted on the CP and can never execute on helper
// A (the retained suspended session refuses preparation, PR #544), the CP has
// no cancel for resume_retiring, and a helper restart would make the command
// permanently unexecutable. r4's success path refuses that state at every
// layer (machine not deleted, holds, open retirement, unretired checkpoint,
// unsettled workspace, no handoff). The abandon mode tears down exactly that
// one enumerated shape and nothing else:
//
//   - the CP: one machine running/resuming on the claimed resume, its one
//     machine reservation, one checkpoint resume_retiring with its one
//     checkpoint reservation, the claimed attempt (no receipt, no copy
//     release, no disposal) and the admitted retirement (no result, no
//     execution row); everything else settled (TransitionState with exactly
//     checkpoints_not_retired=1 and resume_retirements_incomplete=1);
//   - the helper: the owner's ownership record byte-exact as W3c observed it
//     (v1 rev 2 resume_claimed), the source manifest byte-exact, the claimed
//     resume's intent and no other record of the resume or the retirement
//     (no prepared, launched, resumed, disk or ownership entry), no VMM;
//   - no handoff: release A alone in the release root, the installer's bytes
//     for every installed file.
//
// What it does differently from the success path, in order:
//
//  1. plan runs the drain verifier over the workspace without exactly the
//     abandoned owner directory and its two routing records
//     (serviceinstall.VerifyForwardingWorkspaceDrainedExcept): every other
//     owner, route and family must still be drained;
//  2. after the node and helper stop, 02q moves those three entries, by
//     rename on the lab filesystem (nothing is copied or deleted), out of the
//     workspace into <lab>/<Quarantine>/fleet, re-checking the shape first;
//  3. 03 then runs the unmodified product drain and release A's pinned
//     network-recover: they judge the rest of the workspace and the cgroups
//     and namespaces exactly as on the success path;
//  4. every archive precedes every removal: 07 dumps the database, 09 creates
//     the anchors, 09a copies the whole lab filesystem (the quarantine
//     included) and only then 08 drops the database (with --database drop)
//     and 09b-09e remove the lab filesystem.
//
// The helper's close after its stop may be clean or a status-1 close error;
// no other form is accepted, and the unmodified drain still runs after it.
// The code predicts clean: the retained session is the suspended source's,
// which Suspend already stopped (CheckpointExit), so stopCheckpointLocked's
// suspended branch only drops it; the claimed attempt never had a session.
// Status 1 is the fallback if the helper's in-memory state differs (then
// the successor projection reports recovery required); systemd's status
// does not name the error, so the drain at 03 judges what is left.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
)

// AbandonSpec is the one unsettled shape the abandon mode tears down.
type AbandonSpec struct {
	// Name is the operator's --abandon value; it names this shape.
	Name string
	// The CP rows (observe-holds.sh holds-f4post, W3c 06:58:27Z).
	Machine              string
	Node                 string
	MachineGeneration    int64
	VCPUs                int64
	MemoryMiB            int64
	MachineDiskMiB       int64
	Checkpoint           string
	SuspendOp            string
	CheckpointMiB        int64
	ResumeOp             string
	Retirement           string
	RetirementCommandSHA string
	// The helper's owner (the machine's owner operation) and the two files
	// observe-ownership.sh ownership-f4post printed (file SHA-256s).
	Owner               string
	OwnershipFileSHA256 string
	ManifestSHA256      string
	// Artifacts are the checkpoint manifest's artifacts that are verified in
	// place, never copied (m5_abandon_special.go), by their file names in
	// the store and the capture. state.bin is small and archived.
	Artifacts map[string]AbandonArtifact
	// Quarantine is the directory at the lab filesystem root that 02q moves
	// the abandoned fleet entries into.
	Quarantine string
}

// AbandonCP is one read-only REPEATABLE READ snapshot of every row the
// abandoned shape leaves open (abandonQuery). Every list holds the rows of
// its kind that are not settled, whatever they name, so an extra open row of
// any kind differs from the expected snapshot.
type AbandonCP struct {
	Machines               []AbandonMachine        `json:"machines_not_deleted"`
	MachineReservations    []AbandonMachineHold    `json:"machine_reservations_unreleased"`
	Checkpoints            []AbandonCheckpoint     `json:"checkpoints_not_retired"`
	CheckpointReservations []AbandonCheckpointHold `json:"checkpoint_reservations_unreleased"`
	Attempts               []AbandonAttempt        `json:"attempts_of_open_checkpoints"`
	Retirements            []AbandonRetirement     `json:"retirements_incomplete"`
}

type AbandonMachine struct {
	ID         string `json:"id"`
	Desired    string `json:"desired_state"`
	Observed   string `json:"observed_state"`
	CurrentOp  string `json:"current_operation_id"`
	Generation int64  `json:"generation"`
	Node       string `json:"node_id"`
}

type AbandonMachineHold struct {
	Machine   string `json:"machine_id"`
	VCPUs     int64  `json:"vcpus"`
	MemoryMiB int64  `json:"memory_mib"`
	DiskMiB   int64  `json:"disk_mib"`
	// The partial releases (compute, disk, a reboot release receipt) a
	// reservation can record before released_at.
	ComputeReleased bool `json:"compute_released"`
	DiskReleased    bool `json:"disk_released"`
	RebootReleased  bool `json:"reboot_release_recorded"`
}

type AbandonCheckpoint struct {
	ID             string `json:"id"`
	Machine        string `json:"machine_id"`
	State          string `json:"state"`
	Source         string `json:"source_operation_id"`
	SuspendOp      string `json:"suspend_operation_id"`
	Suspended      bool   `json:"suspend_recorded"`
	ResumeOp       string `json:"resume_operation_id"`
	ResumeRecorded bool   `json:"resume_recorded"`
	Abort          bool   `json:"abort_issued"`
	Cleanup        bool   `json:"cleanup_issued"`
	Collect        bool   `json:"collect_issued"`
	ColdRecoveries int    `json:"cold_recoveries"`
}

type AbandonCheckpointHold struct {
	Checkpoint      string `json:"checkpoint_id"`
	DiskMiB         int64  `json:"disk_mib"`
	ReleaseRecorded bool   `json:"release_recorded"`
}

type AbandonAttempt struct {
	Op             string `json:"operation_id"`
	Checkpoint     string `json:"checkpoint_id"`
	Machine        string `json:"machine_id"`
	Node           string `json:"node_id"`
	ResumeRecorded bool   `json:"resume_recorded"`
	AdditionalMiB  int64  `json:"additional_disk_mib"`
	CopyReleases   int    `json:"copy_releases"`
	RebootReleases int    `json:"reboot_copy_releases"`
	Disposals      int    `json:"disposals"`
}

type AbandonRetirement struct {
	Op         string `json:"operation_id"`
	ResumeOp   string `json:"resume_operation_id"`
	Checkpoint string `json:"checkpoint_id"`
	Result     bool   `json:"result_recorded"`
	Retry      bool   `json:"retry_ownership_recorded"`
	Executions int    `json:"executions"`
}

// abandonQuery reads AbandonCP. It issues no write.
const abandonQuery = `SELECT json_build_object(
 'machines_not_deleted', COALESCE((SELECT json_agg(json_build_object('id',id,'desired_state',desired_state,'observed_state',observed_state,'current_operation_id',COALESCE(current_operation_id,''),'generation',generation,'node_id',COALESCE(node_id,'')) ORDER BY id) FROM machines WHERE desired_state<>'deleted' OR observed_state<>'deleted'),'[]'::json),
 'machine_reservations_unreleased', COALESCE((SELECT json_agg(json_build_object('machine_id',machine_id,'vcpus',vcpus,'memory_mib',memory_mib,'disk_mib',disk_mib,'compute_released',compute_released_at IS NOT NULL,'disk_released',disk_released_at IS NOT NULL,'reboot_release_recorded',reboot_compute_release_receipt IS NOT NULL OR reboot_storage_release_receipt IS NOT NULL) ORDER BY machine_id) FROM machine_reservations WHERE released_at IS NULL),'[]'::json),
 'checkpoints_not_retired', COALESCE((SELECT json_agg(json_build_object('id',id,'machine_id',machine_id,'state',state,'source_operation_id',source_operation_id,'suspend_operation_id',suspend_operation_id,'suspend_recorded',suspend_receipt IS NOT NULL,'resume_operation_id',COALESCE(resume_operation_id,''),'resume_recorded',resume_receipt IS NOT NULL,'abort_issued',abort_operation_id IS NOT NULL,'cleanup_issued',cleanup_operation_id IS NOT NULL,'collect_issued',collect_operation_id IS NOT NULL,
   'cold_recoveries',(SELECT count(*) FROM machine_checkpoint_cold_recoveries k WHERE k.checkpoint_id=machine_checkpoints.id)) ORDER BY id) FROM machine_checkpoints WHERE state<>'retired'),'[]'::json),
 'checkpoint_reservations_unreleased', COALESCE((SELECT json_agg(json_build_object('checkpoint_id',checkpoint_id,'disk_mib',disk_mib,'release_recorded',release_receipt IS NOT NULL) ORDER BY checkpoint_id) FROM machine_checkpoint_reservations WHERE released_at IS NULL),'[]'::json),
 'attempts_of_open_checkpoints', COALESCE((SELECT json_agg(json_build_object('operation_id',a.operation_id,'checkpoint_id',a.checkpoint_id,'machine_id',a.machine_id,'node_id',a.node_id,'resume_recorded',a.resume_receipt IS NOT NULL,'additional_disk_mib',a.additional_disk_mib,
   'copy_releases',(SELECT count(*) FROM checkpoint_resume_copy_releases x WHERE x.resume_operation_id=a.operation_id),
   'reboot_copy_releases',(SELECT count(*) FROM machine_reboot_collection_copy_releases y WHERE y.resume_operation_id=a.operation_id),
   'disposals',(SELECT count(*) FROM checkpoint_resume_disposals d WHERE d.resume_operation_id=a.operation_id)) ORDER BY a.operation_id)
   FROM checkpoint_resume_attempts a JOIN machine_checkpoints c ON c.id=a.checkpoint_id WHERE c.state<>'retired'),'[]'::json),
 'retirements_incomplete', COALESCE((SELECT json_agg(json_build_object('operation_id',t.operation_id,'resume_operation_id',t.resume_operation_id,'checkpoint_id',t.checkpoint_id,'result_recorded',t.result IS NOT NULL,'retry_ownership_recorded',t.retry_ownership IS NOT NULL,
   'executions',(SELECT count(*) FROM checkpoint_resume_retirement_executions e WHERE e.retirement_operation_id=t.operation_id)) ORDER BY t.operation_id)
   FROM checkpoint_resume_retirements t WHERE t.completed_at IS NULL),'[]'::json)
)`

const abandonSQL = "BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;\n" + abandonQuery + ";\nCOMMIT;\n"

// expectedAbandonCP is the snapshot the spec binds.
func expectedAbandonCP(a *AbandonSpec) AbandonCP {
	return AbandonCP{
		// Every field is named: a zero value here is a bound "absent".
		Machines:               []AbandonMachine{{ID: a.Machine, Desired: "running", Observed: "resuming", CurrentOp: a.ResumeOp, Generation: a.MachineGeneration, Node: a.Node}},
		MachineReservations:    []AbandonMachineHold{{Machine: a.Machine, VCPUs: a.VCPUs, MemoryMiB: a.MemoryMiB, DiskMiB: a.MachineDiskMiB}},
		Checkpoints:            []AbandonCheckpoint{{ID: a.Checkpoint, Machine: a.Machine, State: "resume_retiring", Source: a.Owner, SuspendOp: a.SuspendOp, Suspended: true, ResumeOp: a.ResumeOp}},
		CheckpointReservations: []AbandonCheckpointHold{{Checkpoint: a.Checkpoint, DiskMiB: a.CheckpointMiB}},
		Attempts:               []AbandonAttempt{{Op: a.ResumeOp, Checkpoint: a.Checkpoint, Machine: a.Machine, Node: a.Node}},
		Retirements:            []AbandonRetirement{{Op: a.Retirement, ResumeOp: a.ResumeOp, Checkpoint: a.Checkpoint}},
	}
}

// abandonHolds are r3's non-zero hold counts for the abandoned shape
// (checkControlPlane); every other count stays zero.
func abandonHolds() map[string]int {
	return map[string]int{"machine reservations": 1, "checkpoint reservations": 1, "open checkpoints": 1}
}

// abandonTransition is the whole run's TransitionState for the abandoned
// shape: W3b's settled machine (checkpoint bd04633b retired, resume 1e58894a
// launched and settled by stop and checkpoint-delete) and W3c's machine
// (checkpoint 077b6672 resume_retiring, resume 6985f424 claimed, retirement
// bab47c9f admitted). No transition row of any kind (W4/W5 never ran).
var abandonTransition = TransitionState{Checkpoints: 2, CheckpointsNotRetired: 1, ResumeAttempts: 2, ResumeRetirements: 1, ResumeRetirementsOpen: 1}

// abandonTransitionSettled is transitionSettled with exactly the abandoned
// checkpoint and retirement open.
func abandonTransitionSettled(t TransitionState) error {
	if t.CheckpointsNotRetired != 1 || t.ResumeRetirementsOpen != 1 {
		return fmt.Errorf("refusing: the abandon mode tears down exactly one unretired checkpoint with one incomplete retirement (found checkpoints_not_retired=%d resume_retirements_incomplete=%d)", t.CheckpointsNotRetired, t.ResumeRetirementsOpen)
	}
	t.CheckpointsNotRetired, t.ResumeRetirementsOpen = 0, 0
	return transitionSettled(t)
}

// m5Abandon is the selected abandon shape, or nil.
func m5Abandon() *AbandonSpec {
	if m5() == nil {
		return nil
	}
	return m5().Abandon
}

// w3cAbandon is the W3c-stuck shape, every value from the W3c evidence
// (docs/reports/m5-lab02-w3c-2026-11-21.md; part 2 evidence
// m5-lab02-w3c-20261122/holds-f4post, ownership-f4post, retire-hash.txt).
var w3cAbandon = AbandonSpec{
	Name:                 "w3c-f4",
	Machine:              "62315312a151482320034d9fb3c8988a",
	Node:                 "d4d897aca240313ebe2c3c7a0cba4947",
	MachineGeneration:    2,
	VCPUs:                1,
	MemoryMiB:            1024,
	MachineDiskMiB:       3584,
	Checkpoint:           "077b6672858411256e5e3d12f378115d",
	SuspendOp:            "1640cefc0b9b9bdfc23c630397976252",
	CheckpointMiB:        10944,
	ResumeOp:             "6985f4241a0e256094551710fd324223",
	Retirement:           "bab47c9f9ac7a9340cdb53205c7eb508",
	RetirementCommandSHA: "8a10fe3acbd785398fa7c56d27ccb0b49aeac27dcb3ee43673860ffe0799166d",
	Owner:                "a65ea46dedfccf296f11b17457b31699",
	OwnershipFileSHA256:  "ef7d12d16f591c7e9c623eba1fe0f45e5e057bf0a5c7636544bed20ccdd5aa10",
	ManifestSHA256:       "43e2e431d41ab87e83889e2e2111460d56bcc9ab3ade4754f052205ea847ed63",
	// The manifest's artifacts (checkpoint-f4post.json: the suspend
	// receipt's, the resume command's and the retirement command's manifest
	// all name these bytes and digests).
	Artifacts: map[string]AbandonArtifact{
		"root.ext4":  {Bytes: 2147483648, SHA256: "601176a9d1309e6d3b9dc6f82ce605afd9f2d376ac4956e1c31df73aa4732abd"},
		"data.ext4":  {Bytes: 1073741824, SHA256: "1e2dd13f58cbf36cfb02506ceaa4f24f2cd1e8ee1256782cfac345dcb023e406"},
		"memory.bin": {Bytes: 536870912, SHA256: "965774131f20ca1b29036266ea61588605eb4a0407d240e83f86752237a0ecb1"},
	},
	Quarantine: "abandoned-w3c-f4",
}

// abandonInstallation is base with the abandoned shape: the W3c G4 record is
// the bound fault record (cleared at F.3), nothing of the handoff exists, the
// transition counts are abandonTransition, and nothing is pending.
func abandonInstallation(base *Installation, a *AbandonSpec) *Installation {
	in := *base
	in.CommandStarts, in.ReceiptPrefixes = map[string]string{}, map[string]string{}
	for k, v := range base.CommandStarts {
		in.CommandStarts[k] = v
	}
	for k, v := range base.ReceiptPrefixes {
		in.ReceiptPrefixes[k] = v
	}
	in.Inputs = append([]string(nil), base.Inputs...)
	s := *base.M5
	s.Pending = nil
	s.FaultCheckpoint, s.FaultOwner = a.Checkpoint, a.Owner
	s.FaultSettled = append([]FaultRecord(nil), base.M5.FaultSettled...)
	s.HandoffStage, s.HandoffWork, s.HandoffToolSHA256, s.HandoffConfigSHA256, s.HandoffReceiptSHA256 = "", "", "", "", ""
	s.TargetNodeUnitSHA256, s.TargetHelperUnitSHA256, s.TargetPreflightSHA256 = "", "", ""
	s.Transition = abandonTransition
	s.Abandon = a
	in.M5 = &s
	return &in
}

// InstallM5W3cAbandon is the M5 installation as W3c left it (stuck at F.4).
var InstallM5W3cAbandon = abandonInstallation(InstallM520261120, &w3cAbandon)

// CurrentM5Abandon is what lab-m5-teardown --abandon binds.
var CurrentM5Abandon = InstallM5W3cAbandon

// AbandonManifest is what plan binds for the abandon mode.
type AbandonManifest struct {
	Name  string    `json:"name"`
	CP    AbandonCP `json:"control_plane_open_rows"`
	Skip  []string  `json:"drain_exempted_workspace_paths"`
	Owner string    `json:"owner_inventory_sha256"`
	// Specials are the abandoned jail's admitted special files (lab paths
	// at the workspace), rechecked at every later lab inventory.
	Specials []SpecialFile `json:"accepted_special_files"`
	// InPlace are the abandoned owner's guest images verified in place and
	// not copied by 09a (lab paths at the workspace, digests).
	InPlace map[string]string `json:"verified_not_copied"`
}

// AbandonReceipt is the abandon part of the receipt.
type AbandonReceipt struct {
	Name        string    `json:"name"`
	CP          AbandonCP `json:"control_plane_open_rows_at_plan"`
	Quarantine  string    `json:"quarantine"`
	Moved       []string  `json:"moved"`
	Quarantined string    `json:"quarantined_inventory_sha256"`
	Added       []string  `json:"added_after_plan"`
}

const stepQuarantine = "02q-abandon-quarantine"

// abandonSkip are the workspace-relative entries plan exempts from the drain
// and 02q moves: the owner directory and its two routing records.
func abandonSkip(a *AbandonSpec) []string {
	return []string{"fleet/" + a.Owner, "fleet/" + a.Owner + ".json", "fleet/" + a.ResumeOp + ".json"}
}

// abandonMoves are the renames of 02q, lab-filesystem-relative.
func abandonMoves(a *AbandonSpec) [][2]string {
	var out [][2]string
	for _, p := range abandonSkip(a) {
		out = append(out, [2]string{workspaceRel + "/" + p, a.Quarantine + "/" + p})
	}
	return out
}

// abandonShape checks the abandoned owner and its routes in a lab
// filesystem inventory under fleet (workspace/fleet before 02q, the
// quarantine's fleet after it).
func abandonShape(inv Inventory, fleet string, a *AbandonSpec) error {
	w := fleet + "/" + a.Owner
	need := func(rel, kind, sha string) error {
		r, ok := inv[rel]
		if !ok || r.Kind != kind || (sha != "" && r.SHA256 != sha) {
			return fmt.Errorf("refusing: the abandoned shape differs at %s (abandon %s)", rel, a.Name)
		}
		return nil
	}
	for _, c := range []struct{ rel, kind, sha string }{
		{w, "dir", ""},
		{fleet + "/" + a.Owner + ".json", "file", ""},
		{fleet + "/" + a.ResumeOp + ".json", "file", ""},
		{w + "/checkpoint-artifacts/" + a.Checkpoint + ".ownership.json", "file", a.OwnershipFileSHA256},
		{w + "/checkpoint-artifacts/" + a.Checkpoint + "/manifest.json", "file", a.ManifestSHA256},
		{w + "/persistent-checkpoints/" + a.ResumeOp + ".resume-intent.json", "file", ""},
	} {
		if err := need(c.rel, c.kind, c.sha); err != nil {
			return err
		}
	}
	// The claimed resume left its intent and nothing else; the retirement
	// left nothing on the helper.
	intent := w + "/persistent-checkpoints/" + a.ResumeOp + ".resume-intent.json"
	for rel := range inv {
		if !under(rel, w) {
			continue
		}
		base := filepath.Base(rel)
		if (strings.HasPrefix(base, a.ResumeOp) && rel != intent) || strings.Contains(rel, a.Retirement) {
			return fmt.Errorf("refusing: the claimed resume or the retirement has a record on the helper beyond the claim: %s (abandon %s)", rel, a.Name)
		}
	}
	return nil
}

// subtreeDigest is the normalized inventory digest of the abandoned entries
// (owner directory and routes) under fleet.
func subtreeDigest(inv Inventory, fleet string, a *AbandonSpec) string {
	out := map[string]labNormal{}
	for k, r := range inv {
		for _, p := range abandonSkip(a) {
			full := fleet + "/" + strings.TrimPrefix(p, "fleet/")
			if k == full || under(k, full) {
				out[strings.TrimPrefix(k, fleet+"/")] = labNormal{r.Kind, r.UID, r.GID, r.Mode, r.Size, r.SHA256}
			}
		}
	}
	return digest(canonical(out))
}

// abandonPlan runs the abandon checks plan adds to m5Plan.
func (e *Env) abandonPlan(ctx context.Context, m *Manifest, specials []SpecialFile) error {
	a := m5Abandon()
	h, err := e.m5Host()
	if err != nil {
		return err
	}
	cp, err := h.AbandonState(ctx)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(cp, expectedAbandonCP(a)) {
		b, _ := json.Marshal(cp)
		return fmt.Errorf("refusing: the open control-plane rows differ from the abandoned shape %s: %s", a.Name, b)
	}
	if _, ok := m.M5.LabFS[a.Quarantine]; ok {
		return fmt.Errorf("refusing: the quarantine %s already exists on the lab filesystem", a.Quarantine)
	}
	if err = abandonShape(m.M5.LabFS, workspaceRel+"/fleet", a); err != nil {
		return err
	}
	if !specialsConsistent(specials, a) {
		return errors.New("refusing: an admitted special file is not in the abandoned owner's workspace jail")
	}
	inPlace, err := abandonInPlace(m.M5.LabFS, m.M5.LabFS, a)
	if err != nil {
		return err
	}
	if specials == nil {
		specials = []SpecialFile{}
	}
	m.M5.Abandon = &AbandonManifest{Name: a.Name, CP: cp, Skip: abandonSkip(a), Owner: subtreeDigest(m.M5.LabFS, workspaceRel+"/fleet", a), Specials: specials, InPlace: inPlace}
	return nil
}

// abandonConsistent re-checks at apply what plan bound for the abandon mode.
func abandonConsistent(x *M5Manifest) bool {
	a := m5Abandon()
	if (a == nil) != (x.Abandon == nil) {
		return false
	}
	if a == nil {
		return true
	}
	if x.Abandon.Specials == nil || !specialsConsistent(x.Abandon.Specials, a) || x.Abandon.InPlace == nil {
		return false
	}
	for k, v := range x.Abandon.InPlace {
		if !strings.HasPrefix(k, workspaceRel+"/fleet/"+a.Owner+"/") || !hexPin.MatchString(v) {
			return false
		}
	}
	return x.Abandon.Name == a.Name && reflect.DeepEqual(x.Abandon.CP, expectedAbandonCP(a)) && reflect.DeepEqual(x.Abandon.Skip, abandonSkip(a)) && hexPin.MatchString(x.Abandon.Owner)
}

// recheckAbandon requires the open rows to still equal the plan (apply 00
// and 06, through recheckControlPlane).
func (e *Env) recheckAbandon(ctx context.Context, m *Manifest) error {
	h, err := e.m5Host()
	if err != nil {
		return err
	}
	cp, err := h.AbandonState(ctx)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(cp, m.M5.Abandon.CP) {
		return errors.New("the abandoned shape's open control-plane rows changed since plan")
	}
	return nil
}

type quarantineRecord struct {
	Quarantine  string   `json:"quarantine"`
	Moved       []string `json:"moved"`
	Quarantined string   `json:"quarantined_inventory_sha256"`
	Added       []string `json:"added_after_plan"`
}

// stepAbandonQuarantine (02q) moves the abandoned owner directory and its
// two routing records out of the workspace, by rename on the lab filesystem,
// after the node and helper have stopped and before 03 runs the unmodified
// drain. Each rename is resumable: a source present with no target is moved,
// a target present with no source is already moved, anything else refuses.
func (e *Env) stepAbandonQuarantine(ctx context.Context, m *Manifest, sha string) error {
	a := m5Abandon()
	q := a.Quarantine
	verifyQuarantine := func() (quarantineRecord, error) {
		inv, _, err := e.labInventory(m.M5.Abandon)
		if err != nil {
			return quarantineRecord{}, err
		}
		for _, mv := range abandonMoves(a) {
			if _, ok := inv[mv[0]]; ok {
				return quarantineRecord{}, fmt.Errorf("abandoned entry still in the workspace: %s", mv[0])
			}
		}
		if err = abandonShape(inv, q+"/fleet", a); err != nil {
			return quarantineRecord{}, err
		}
		rec := quarantineRecord{Quarantine: labMount() + "/" + q, Quarantined: subtreeDigest(inv, q+"/fleet", a)}
		for _, mv := range abandonMoves(a) {
			rec.Moved = append(rec.Moved, mv[0]+" -> "+mv[1])
		}
		// Paths the helper's stop wrote below the abandoned owner after the
		// plan (archived with the rest; reported, not interpreted).
		for k := range inv {
			if !under(k, q+"/fleet") {
				continue
			}
			planned := workspaceRel + "/fleet/" + strings.TrimPrefix(k, q+"/fleet/")
			if _, ok := m.M5.LabFS[planned]; !ok && k != q+"/fleet" {
				rec.Added = append(rec.Added, k)
			}
		}
		sort.Strings(rec.Added)
		return rec, nil
	}
	if ok, detail, err := e.readStep(stepQuarantine, "done", sha); err != nil || ok {
		if err != nil {
			return err
		}
		var rec quarantineRecord
		if err = json.Unmarshal(detail, &rec); err != nil {
			return err
		}
		// Once 09b began the lab filesystem is no longer there to re-read;
		// 09a verified the archive against the settled tree that holds the
		// quarantine.
		if unmounting, _, err := e.readStep(stepLabUnmount, "intent", sha); err != nil || unmounting {
			return err
		}
		got, err := verifyQuarantine()
		if err != nil || !reflect.DeepEqual(got, rec) {
			return errors.New("abandon quarantine differs from its completion record")
		}
		return nil
	}
	if err := e.requireDone(sha, stopStepFor(NodeUnit), stopStepFor(HelperUnit)); err != nil {
		return err
	}
	if err := e.guardStep(ctx, m, sha, nil); err != nil {
		return err
	}
	for _, u := range []string{NodeUnit, HelperUnit} {
		if _, err := e.unitIs(ctx, u, func(s UnitState) bool { return loadedFrom(u)(s) && stopped(s) }); err != nil {
			return err
		}
	}
	intent, _, err := e.readStep(stepQuarantine, "intent", sha)
	if err != nil {
		return err
	}
	if !intent {
		live, _, err := e.labInventory(m.M5.Abandon)
		if err != nil {
			return err
		}
		if _, ok := live[q]; ok {
			return fmt.Errorf("the quarantine %s exists before its intent", q)
		}
		if err = abandonShape(live, workspaceRel+"/fleet", a); err != nil {
			return err
		}
		if err = e.writeStep(stepQuarantine, "intent", sha, map[string]any{"moves": abandonMoves(a), "owner_inventory_sha256_at_plan": m.M5.Abandon.Owner}, true); err != nil {
			return err
		}
	}
	for _, d := range []string{q, q + "/fleet"} {
		p := labMount() + "/" + d
		if ok, err := exists(e.path(p)); err != nil {
			return err
		} else if !ok {
			if err = os.Mkdir(e.path(p), 0o700); err != nil {
				return err
			}
			if err = os.Chmod(e.path(p), 0o700); err != nil {
				return err
			}
			if err = syncDir(e.path(filepath.Dir(p))); err != nil {
				return err
			}
		}
		r, err := e.inventoryRoot(p)
		if err != nil || r.Kind != "dir" || r.UID != e.RootUID || r.Mode != 0o700 {
			return fmt.Errorf("quarantine directory is not root 0700: %s", p)
		}
	}
	for i, mv := range abandonMoves(a) {
		src, dst := labMount()+"/"+mv[0], labMount()+"/"+mv[1]
		hasSrc, err := exists(e.path(src))
		if err != nil {
			return err
		}
		hasDst, err := exists(e.path(dst))
		if err != nil {
			return err
		}
		switch {
		case hasSrc && !hasDst:
			if err = e.Rename(e.path(src), e.path(dst)); err != nil {
				return err
			}
			if err = e.fault(fmt.Sprintf("abandon-quarantine:after-rename:%d", i)); err != nil {
				return err
			}
		case !hasSrc && hasDst:
		default:
			return fmt.Errorf("abandon quarantine cannot resume: %s present=%v, %s present=%v; coordinator review required", src, hasSrc, dst, hasDst)
		}
	}
	for _, d := range []string{labMount() + "/" + workspaceRel + "/fleet", labMount() + "/" + q + "/fleet"} {
		if err = syncDir(e.path(d)); err != nil {
			return err
		}
	}
	rec, err := verifyQuarantine()
	if err != nil {
		return err
	}
	return e.writeStep(stepQuarantine, "done", sha, rec, false)
}

// abandonReceipt builds the receipt section from the plan and 02q.
func (e *Env) abandonReceipt(m *Manifest, sha string) (*AbandonReceipt, error) {
	ok, detail, err := e.readStep(stepQuarantine, "done", sha)
	var rec quarantineRecord
	if err != nil || !ok || json.Unmarshal(detail, &rec) != nil {
		return nil, errors.New("abandon quarantine record missing")
	}
	return &AbandonReceipt{Name: m.M5.Abandon.Name, CP: m.M5.Abandon.CP, Quarantine: rec.Quarantine, Moved: rec.Moved, Quarantined: rec.Quarantined, Added: rec.Added}, nil
}
