package m3teardown

// The r4 abandon mode: the teardown of one installation a window left in a
// state the success path refuses, by exactly one enumerated shape
// (AbandonSpec) and nothing else. Two shapes are known.
//
// W3c-F4 (runbook "M-A. Abandon teardown of the W3c-stuck installation",
// 22 November, kind AbandonRetiring). W3c stopped at F.4 with a state REV_S
// cannot settle: the retirement bab47c9f… is admitted on the CP and can never
// execute on helper A (the retained suspended session refuses preparation,
// PR #544), the CP has no cancel for resume_retiring, and a helper restart
// would make the command permanently unexecutable. Bound:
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
// W5-I2 (runbook "M-B. Abandon teardown of the W5-stuck installation",
// kind AbandonRetryable). W5 stopped at I.2 on the W2′ install: after the W4
// handoff A2 -> B2 the helper refuses the transition evidence (the handoff's
// preflight.json rewrite changes HostGeneration.PreflightPolicySHA256, which
// ValidateCheckpointTransitionDiff refuses; PR #583), so no transition can
// be admitted from the A2 source, and the user chose a product fix (b′) and a
// REV_S3 re-freeze with a fresh install. The checkpoint stays
// resume_retryable for good. Bound:
//
//   - the CP: the machine suspended/suspended on the retired resume, its
//     reservation with compute released and disk held, the checkpoint
//     resume_retryable with its reservation, the one resume attempt retired
//     and disposed (one completed retirement and one completed disposal, one
//     execution each, never launched), no incomplete retirement, and the one
//     approved transition policy, expired and never prepared; every
//     transition table empty (TransitionState: one checkpoint not retired,
//     nothing else open);
//   - the helper: the owner's v2 rev 3 resume_retryable ownership record and
//     the source manifest byte-exact, the resume's six records exactly
//     (intent, retirement intent, retired, disposed, the retirement plan and
//     the disposal intent) and no other path naming the resume, the
//     retirement or the disposal;
//   - the handoff: the success path's handoff binding unchanged (B2 units
//     and preflight.json at the receipt's target bytes over the installer's,
//     release B2 beside A2, the services on B2), plus the receipt's three
//     backups pinned to the W4 values;
//   - the delivery stage exactly: W3′'s retire and dispose runs and W5's two
//     evidence runs, each restored with the CLI's exit 1, every file named
//     and the evidence-bearing ones pinned to the printed bytes.
//
// What the abandon mode does differently from the success path, in order:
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
// For W3c the code predicts clean: the retained session is the suspended
// source's, which Suspend already stopped (CheckpointExit), so
// stopCheckpointLocked's suspended branch only drops it; the claimed attempt
// never had a session. For W5 the helper is the B2 process the handoff
// started (07:33Z): it never ran the source, and the retired attempt never
// launched, so it holds no session to close either. Status 1 is the fallback
// if the helper's in-memory state differs (then the successor projection
// reports recovery required); systemd's status does not name the error, so
// the drain at 03 judges what is left.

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

// AbandonKind names which of the known unsettled shapes a spec binds: the
// open control-plane rows, the transition counts and the helper records each
// leaves differ.
type AbandonKind string

const (
	// AbandonRetiring is W3c's F.4 shape: machine running/resuming on a
	// claimed resume, the checkpoint resume_retiring with an admitted,
	// unexecuted retirement, no handoff.
	AbandonRetiring AbandonKind = "resume_retiring"
	// AbandonRetryable is W5's I.2 shape: machine suspended/suspended, the
	// checkpoint resume_retryable after its one resume was retired and
	// disposed, the W4 handoff completed, one approved transition policy and
	// no transition row.
	AbandonRetryable AbandonKind = "resume_retryable"
)

// AbandonSpec is the one unsettled shape the abandon mode tears down.
type AbandonSpec struct {
	// Name is the operator's --abandon value; it names this shape.
	Name string
	Kind AbandonKind
	// The CP rows (W3c: observe-holds.sh holds-f4post, 06:58:27Z; W5:
	// holds-close, 08:32:40Z).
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
	// Disposal and its command (AbandonRetryable: the completed F.5
	// disposal; empty for AbandonRetiring, which has none).
	Disposal           string
	DisposalCommandSHA string
	DisposalCopyMiB    int64
	// The helper's owner (the machine's owner operation) and the two files
	// observe-ownership.sh printed (file SHA-256s).
	Owner               string
	OwnershipFileSHA256 string
	ManifestSHA256      string
	// ResumeRecords are the owner-relative paths that name the resume: each
	// must exist as a file, and no other path below the owner may name the
	// resume, the retirement or the disposal.
	ResumeRecords []string
	// Artifacts are the checkpoint manifest's artifacts that are verified in
	// place, never copied (m5_abandon_special.go), by their file names in
	// the store and the capture. state.bin is small and archived.
	Artifacts map[string]AbandonArtifact
	// Policies are the transition policies the CP holds (AbandonRetryable:
	// W5's I.1 policy, expired and never prepared; none for W3c).
	Policies []AbandonPolicy
	// Transition is the whole run's TransitionState.
	Transition TransitionState
	// HandoffBackups (AbandonRetryable) are the W4 receipt's backups by
	// destination: the installer's bytes, which r4 also requires equal to
	// complete.json's (m5Handoff).
	HandoffBackups map[string]string
	// Delivery (AbandonRetryable) is the delivery stage's exact contents;
	// nil keeps the success path's rule (root protection and location only).
	Delivery *AbandonDelivery
	// Quarantine is the directory at the lab filesystem root that 02q moves
	// the abandoned fleet entries into.
	Quarantine string
	// DeadNode (w5-i2 only, runbook M-B attempt 3) is the dead node unit
	// form accepted with a CP-only revoke and an expired certificate
	// (m5_dead_node.go); nil keeps #472's revoked exit as the only form.
	DeadNode *DeadNodeForm
}

// handoffRan is whether the shape's installation went through the W4
// handoff (the success path's handoff binding then holds unchanged).
func (a *AbandonSpec) handoffRan() bool { return a.Kind == AbandonRetryable }

// AbandonDelivery is the delivery stage as the abandoned windows left it:
// the inputs uploaded into inputs/ (name -> sha256) and every run.
type AbandonDelivery struct {
	Inputs map[string]string
	Runs   []AbandonDeliveryRun
}

// AbandonDeliveryRun is one deliver.sh MODE=deliver run (WORK=Name) whose
// wrapper restored the daemon after the CLI exited 1: runs/<Name>/ with
// receipt.json, original-unit, output.json, error.txt (and input.json for
// the evidence command), and runs/<Name>.delivery.json, .deliver.stdout and
// .deliver.stderr beside it. The pinned hashes are the bytes deliver.sh
// printed (the receipt verbatim, the config, the input and the error hashes).
type AbandonDeliveryRun struct {
	Name           string
	Command        string
	ReceiptSHA256  string
	ConfigSHA256   string
	NodeUnitSHA256 string
	ErrorSHA256    string
	// Input is the inputs/ file the run copied to input.json ("" when the
	// command takes none).
	Input string
}

// AbandonCP is one read-only REPEATABLE READ snapshot of every row the
// abandoned shape leaves open (abandonQuery). Every list holds the rows of
// its kind that are not settled, whatever they name, so an extra open row of
// any kind differs from the expected snapshot. The retirements and disposals
// of the unretired checkpoints, and every transition policy, are listed
// whether complete or not.
type AbandonCP struct {
	Machines               []AbandonMachine        `json:"machines_not_deleted"`
	MachineReservations    []AbandonMachineHold    `json:"machine_reservations_unreleased"`
	Checkpoints            []AbandonCheckpoint     `json:"checkpoints_not_retired"`
	CheckpointReservations []AbandonCheckpointHold `json:"checkpoint_reservations_unreleased"`
	Attempts               []AbandonAttempt        `json:"attempts_of_open_checkpoints"`
	Retirements            []AbandonRetirement     `json:"retirements_incomplete"`
	OpenRetirements        []AbandonRetirement     `json:"retirements_of_open_checkpoints"`
	OpenDisposals          []AbandonDisposal       `json:"disposals_of_open_checkpoints"`
	Policies               []AbandonPolicy         `json:"transition_policies"`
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

type AbandonDisposal struct {
	Op         string `json:"operation_id"`
	Retirement string `json:"retirement_operation_id"`
	ResumeOp   string `json:"resume_operation_id"`
	Checkpoint string `json:"checkpoint_id"`
	Kind       string `json:"reservation_kind"`
	CopyMiB    int64  `json:"copy_disk_mib"`
	Result     bool   `json:"result_recorded"`
	Executions int    `json:"executions"`
}

// AbandonPolicy is one checkpoint_transition_policies row: its approved
// policy's pair and window, whether it was revoked, whether it has expired
// at the read (clock_timestamp), and how many preparations name it.
type AbandonPolicy struct {
	ID           string `json:"id"`
	Pool         string `json:"pool"`
	SHA256       string `json:"policy_sha256"`
	Source       string `json:"source_helper_sha256"`
	Target       string `json:"target_helper_sha256"`
	NotBefore    string `json:"not_before"`
	ExpiresAt    string `json:"expires_at"`
	Revoked      bool   `json:"revoked"`
	Expired      bool   `json:"expired"`
	Preparations int    `json:"preparations"`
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
   FROM checkpoint_resume_retirements t WHERE t.completed_at IS NULL),'[]'::json),
 'retirements_of_open_checkpoints', COALESCE((SELECT json_agg(json_build_object('operation_id',t.operation_id,'resume_operation_id',t.resume_operation_id,'checkpoint_id',t.checkpoint_id,'result_recorded',t.result IS NOT NULL,'retry_ownership_recorded',t.retry_ownership IS NOT NULL,
   'executions',(SELECT count(*) FROM checkpoint_resume_retirement_executions e WHERE e.retirement_operation_id=t.operation_id)) ORDER BY t.operation_id)
   FROM checkpoint_resume_retirements t JOIN machine_checkpoints c ON c.id=t.checkpoint_id WHERE c.state<>'retired'),'[]'::json),
 'disposals_of_open_checkpoints', COALESCE((SELECT json_agg(json_build_object('operation_id',d.operation_id,'retirement_operation_id',d.retirement_operation_id,'resume_operation_id',d.resume_operation_id,'checkpoint_id',d.checkpoint_id,'reservation_kind',d.reservation_kind,'copy_disk_mib',d.copy_disk_mib,'result_recorded',d.result IS NOT NULL,
   'executions',(SELECT count(*) FROM checkpoint_resume_disposal_executions x WHERE x.disposal_operation_id=d.operation_id)) ORDER BY d.operation_id)
   FROM checkpoint_resume_disposals d JOIN machine_checkpoints c ON c.id=d.checkpoint_id WHERE c.state<>'retired'),'[]'::json),
 'transition_policies', COALESCE((SELECT json_agg(json_build_object('id',o.id,'pool',o.pool,'policy_sha256',o.policy_sha256,'source_helper_sha256',COALESCE(o.policy->>'source_helper_sha256',''),'target_helper_sha256',COALESCE(o.policy->>'target_helper_sha256',''),
   'not_before',COALESCE(o.policy->>'not_before',''),'expires_at',COALESCE(o.policy->>'expires_at',''),'revoked',EXISTS(SELECT 1 FROM checkpoint_transition_policy_revocations r WHERE r.policy_id=o.id),
   'expired',COALESCE((o.policy->>'expires_at')::timestamptz<=clock_timestamp(),false),'preparations',(SELECT count(*) FROM checkpoint_transition_preparations p WHERE p.policy_id=o.id)) ORDER BY o.id)
   FROM checkpoint_transition_policies o),'[]'::json)
)`

const abandonSQL = "BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;\n" + abandonQuery + ";\nCOMMIT;\n"

// expectedAbandonCP is the snapshot the spec binds. Every field is named: a
// zero value here is a bound "absent", and an empty list a bound "none".
func expectedAbandonCP(a *AbandonSpec) AbandonCP {
	policies := append([]AbandonPolicy{}, a.Policies...)
	switch a.Kind {
	case AbandonRetiring:
		return AbandonCP{
			Machines:               []AbandonMachine{{ID: a.Machine, Desired: "running", Observed: "resuming", CurrentOp: a.ResumeOp, Generation: a.MachineGeneration, Node: a.Node}},
			MachineReservations:    []AbandonMachineHold{{Machine: a.Machine, VCPUs: a.VCPUs, MemoryMiB: a.MemoryMiB, DiskMiB: a.MachineDiskMiB}},
			Checkpoints:            []AbandonCheckpoint{{ID: a.Checkpoint, Machine: a.Machine, State: "resume_retiring", Source: a.Owner, SuspendOp: a.SuspendOp, Suspended: true, ResumeOp: a.ResumeOp}},
			CheckpointReservations: []AbandonCheckpointHold{{Checkpoint: a.Checkpoint, DiskMiB: a.CheckpointMiB}},
			Attempts:               []AbandonAttempt{{Op: a.ResumeOp, Checkpoint: a.Checkpoint, Machine: a.Machine, Node: a.Node}},
			Retirements:            []AbandonRetirement{{Op: a.Retirement, ResumeOp: a.ResumeOp, Checkpoint: a.Checkpoint}},
			OpenRetirements:        []AbandonRetirement{{Op: a.Retirement, ResumeOp: a.ResumeOp, Checkpoint: a.Checkpoint}},
			OpenDisposals:          []AbandonDisposal{},
			Policies:               policies,
		}
	case AbandonRetryable:
		return AbandonCP{
			// The suspended machine still names the retired resume as its
			// current operation (F.4 restores resume_retryable, not the
			// machine row); the reservation released compute at the suspend
			// and holds the disk.
			Machines:               []AbandonMachine{{ID: a.Machine, Desired: "suspended", Observed: "suspended", CurrentOp: a.ResumeOp, Generation: a.MachineGeneration, Node: a.Node}},
			MachineReservations:    []AbandonMachineHold{{Machine: a.Machine, VCPUs: a.VCPUs, MemoryMiB: a.MemoryMiB, DiskMiB: a.MachineDiskMiB, ComputeReleased: true}},
			Checkpoints:            []AbandonCheckpoint{{ID: a.Checkpoint, Machine: a.Machine, State: "resume_retryable", Source: a.Owner, SuspendOp: a.SuspendOp, Suspended: true, ResumeOp: a.ResumeOp}},
			CheckpointReservations: []AbandonCheckpointHold{{Checkpoint: a.Checkpoint, DiskMiB: a.CheckpointMiB}},
			Attempts:               []AbandonAttempt{{Op: a.ResumeOp, Checkpoint: a.Checkpoint, Machine: a.Machine, Node: a.Node, Disposals: 1}},
			Retirements:            []AbandonRetirement{},
			OpenRetirements:        []AbandonRetirement{{Op: a.Retirement, ResumeOp: a.ResumeOp, Checkpoint: a.Checkpoint, Result: true, Retry: true, Executions: 1}},
			OpenDisposals:          []AbandonDisposal{{Op: a.Disposal, Retirement: a.Retirement, ResumeOp: a.ResumeOp, Checkpoint: a.Checkpoint, Kind: "checkpoint_initial", CopyMiB: a.DisposalCopyMiB, Result: true, Executions: 1}},
			Policies:               policies,
		}
	}
	// An unknown kind binds nothing a live database can equal.
	return AbandonCP{Machines: []AbandonMachine{{ID: "unknown abandon kind " + string(a.Kind)}}}
}

// abandonHolds are r3's non-zero hold counts for the abandoned shape
// (checkControlPlane); every other count stays zero. Both shapes hold the
// machine's reservation, the checkpoint's reservation and the open
// checkpoint (resume_retiring and resume_retryable are neither retired,
// aborted nor running).
func abandonHolds() map[string]int {
	return map[string]int{"machine reservations": 1, "checkpoint reservations": 1, "open checkpoints": 1}
}

// abandonTransition is the whole run's TransitionState for the W3c shape:
// W3b's settled machine (checkpoint bd04633b retired, resume 1e58894a
// launched and settled by stop and checkpoint-delete) and W3c's machine
// (checkpoint 077b6672 resume_retiring, resume 6985f424 claimed, retirement
// bab47c9f admitted). No transition row of any kind (W4/W5 never ran).
var abandonTransition = TransitionState{Checkpoints: 2, CheckpointsNotRetired: 1, ResumeAttempts: 2, ResumeRetirements: 1, ResumeRetirementsOpen: 1}

// w5AbandonTransition is the W2′ install's whole run for the W5 shape
// (its own database ac_m5_77b353e6872a, fresh at W2′). Rows by step:
//
//	checkpoints           1: W3′'s E.4 source c7fdb796… (not retired)
//	resume_attempts       1: W3′'s F.3 resume cc7e8370… (claimed, never
//	                         launched; the I.4 admission that would insert
//	                         the transition's resume never ran)
//	resume_retirements    1: F.4 e1f688a6… (completed, one execution)
//	resume_disposals      1: F.5 d659864b… (completed, one execution)
//	transition_attempts   0, lifecycle 0, owner observations 0, grants 0,
//	preparations          0: I.2 refused at the helper before the CP prepare
//	                         (I.3), in both W5 runs
//	cancellations         0, ordinary disposals 0
//
// m5RerunSuccessTransition less K.1's successor checkpoint and resume, I.4's
// transition resume and attempt, K.2/K.3 and I.3's preparation.
var w5AbandonTransition = TransitionState{Checkpoints: 1, CheckpointsNotRetired: 1, ResumeAttempts: 1, ResumeRetirements: 1, ResumeDisposals: 1}

// abandonTransitionSettled is transitionSettled with exactly the abandoned
// checkpoint open, and as many incomplete retirements as the shape binds.
func abandonTransitionSettled(t TransitionState) error {
	want := m5Abandon().Transition.ResumeRetirementsOpen
	if t.CheckpointsNotRetired != 1 || t.ResumeRetirementsOpen != want {
		return fmt.Errorf("refusing: the abandon mode tears down exactly one unretired checkpoint with %d incomplete retirement(s) (found checkpoints_not_retired=%d resume_retirements_incomplete=%d)", want, t.CheckpointsNotRetired, t.ResumeRetirementsOpen)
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

// m5HandoffRan is whether the selected M5 installation went through the W4
// handoff: the success path, or an abandon shape after it (W5).
func m5HandoffRan() bool {
	a := m5Abandon()
	return a == nil || a.handoffRan()
}

// w3cAbandon is the W3c-stuck shape, every value from the W3c evidence
// (docs/reports/m5-lab02-w3c-2026-11-21.md; part 2 evidence
// m5-lab02-w3c-20261122/holds-f4post, ownership-f4post, retire-hash.txt).
var w3cAbandon = AbandonSpec{
	Name:                 "w3c-f4",
	Kind:                 AbandonRetiring,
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
	// The claimed resume left its intent and nothing else.
	ResumeRecords: []string{"persistent-checkpoints/6985f4241a0e256094551710fd324223.resume-intent.json"},
	// The manifest's artifacts (checkpoint-f4post.json: the suspend
	// receipt's, the resume command's and the retirement command's manifest
	// all name these bytes and digests).
	Artifacts: map[string]AbandonArtifact{
		"root.ext4":  {Bytes: 2147483648, SHA256: "601176a9d1309e6d3b9dc6f82ce605afd9f2d376ac4956e1c31df73aa4732abd"},
		"data.ext4":  {Bytes: 1073741824, SHA256: "1e2dd13f58cbf36cfb02506ceaa4f24f2cd1e8ee1256782cfac345dcb023e406"},
		"memory.bin": {Bytes: 536870912, SHA256: "965774131f20ca1b29036266ea61588605eb4a0407d240e83f86752237a0ecb1"},
	},
	Policies:   []AbandonPolicy{},
	Transition: abandonTransition,
	Quarantine: "abandoned-w3c-f4",
}

// w5Abandon is the W5-stuck shape of the W2′ install (runbook M-B), every
// value from the W3′, W4 and W5 evidence: the CP rows of W5's holds-close
// (08:32:40Z, docs/reports/m5-lab02-w5-2026-11-23.md), the owner's records
// of ownership-close (08:32:44Z, byte-equal to W3′'s ownership-g), the
// checkpoint manifest's artifacts of checkpoint-close.json (manifest
// 66ec9725…), the handoff backups of W4's receipt
// (docs/reports/m5-lab02-w4-2026-11-22.md) and the four delivery runs as
// deliver.sh printed them (W3′ deliver-retire and deliver-dispose, W5 chain
// r1 and r2 deliver-evidence-r<N>).
var w5Abandon = AbandonSpec{
	Name:              "w5-i2",
	Kind:              AbandonRetryable,
	Machine:           "83ca84e4c5b84e494f96a61a5bff2064",
	Node:              "4f11d9de8b85b2f0cf620a6014facd66",
	MachineGeneration: 2,
	VCPUs:             1,
	MemoryMiB:         1024,
	MachineDiskMiB:    3584,
	Checkpoint:        "c7fdb7962ba19753bab256c40b70fb46",
	SuspendOp:         "5a056fb0237062f91db65454f4d0b2c3",
	CheckpointMiB:     7296,
	ResumeOp:          "cc7e8370a61df573b77ad7d69c41e599",
	Retirement:        "e1f688a6753f362cdbbea4cdb91ba3bb",
	// The F.4 and F.5 deliveries' command_sha256 (their receipts' arguments).
	RetirementCommandSHA: "58176387246aa903b2145b34ccf69f8d0bbb5b09370485f219d29c959856be90",
	Disposal:             "d659864bd577f6b43907a0ec8b20d182",
	DisposalCommandSHA:   "1c93982eeac8fcb6d87e85c8dc15a375161a1153f090d90854fe03bbbf9b701a",
	DisposalCopyMiB:      3648,
	Owner:                "ccd2c3b795065d4e6451f4b39a2eea8e",
	// v2 rev 3 resume_retryable, one retired attempt (cc7e8370…).
	OwnershipFileSHA256: "cfe9fd980f6bd086963531405462e0bcc9f3458476e45050632d37380ee8b57f",
	ManifestSHA256:      "66ec9725fc3862eedcddc005706c55389c0f33d54fac16f151661e0105b479f6",
	// The resume's records, as ownership-close listed them: its claim, its
	// retirement (intent, plan, receipt) and its disposal (intent, receipt).
	// The retirement's quarantine checkpoint-resume-quarantine/<resume> is
	// gone with the disposal (the product's reboot inventory requires it
	// absent then), so it is not listed and refuses if present.
	ResumeRecords: []string{
		"checkpoint-resume-disposals/cc7e8370a61df573b77ad7d69c41e599.json",
		"checkpoint-resume-retirements/cc7e8370a61df573b77ad7d69c41e599.json",
		"persistent-checkpoints/cc7e8370a61df573b77ad7d69c41e599.resume-disposed.json",
		"persistent-checkpoints/cc7e8370a61df573b77ad7d69c41e599.resume-intent.json",
		"persistent-checkpoints/cc7e8370a61df573b77ad7d69c41e599.resume-retired.json",
		"persistent-checkpoints/cc7e8370a61df573b77ad7d69c41e599.resume-retirement-intent.json",
	},
	Artifacts: map[string]AbandonArtifact{
		"root.ext4":  {Bytes: 2147483648, SHA256: "5d967a95315ed99d3732a5c07633361a4c8c0cddbc1fe7cbffbd4c01487e1e1a"},
		"data.ext4":  {Bytes: 1073741824, SHA256: "5105f5ff542c0e735bc718b5aabe2f503a7e1f954e5d77e4c88ee01c4ceff09b"},
		"memory.bin": {Bytes: 536870912, SHA256: "255b70b0ab48a84c2e540af6cdf1f7045fa871c4b6bcf5eca7c6bdf402829321"},
	},
	// W5 I.1 (07:57:16Z): approved, never revoked, expired on its own at
	// 12:56:04Z; I.3 never ran, so no preparation names it. M-B plans only
	// after it expired.
	Policies: []AbandonPolicy{{
		ID: "b48da1380d3f76383928c37b4ffff3dc", Pool: "lab", SHA256: "a74a8f5b94f3380f8129a4c9fc8229d7568257d5e3acd3578af2629eb5972c27",
		Source: "c0ec99dca9543d5db1d1d6f96e9e6c713aa417a1f5def5518ea27f59416de38f", Target: "cc3de14f254317a8b78717aef11a3df4afbcfd62d3bcf3d026113b152571582e",
		NotBefore: "2026-11-23T07:56:04Z", ExpiresAt: "2026-11-23T12:56:04Z", Expired: true,
	}},
	Transition: w5AbandonTransition,
	// W4's receipt backups (runs/handoff/source-0..2): NODE_UNIT_A2 (W3′
	// F.0), the A2 helper unit and the A2 preflight.json, whose node-agent
	// pin the handoff moved to B2 (249d8f64… -> TargetPreflightSHA256
	// 8b69db50…).
	HandoffBackups: map[string]string{
		UnitDir + "/" + NodeUnit:       "ccb16955bd9ffa07af97d2b6e8ef0a22d5dd39ff4ab45495b74b7c2671d6ce36",
		UnitDir + "/" + HelperUnit:     "043595a371cfee7f102d3e7936d523cc62303bdecfa2f77cda928e4ef08825b5",
		ConfigRoot + "/preflight.json": "249d8f642c716f76360e34bab9b287bb46d8d959664dee637bddf401380ea1fa",
	},
	Delivery: &AbandonDelivery{
		// W5's two uploads (upload.py, the driver's selectors).
		Inputs: map[string]string{
			"selectors-r1.json": "456fd1947dc54dcfa0dcbf7a320b47c26b2b85a22fd1c8d4a3553e0022d4fe8a",
			"selectors-r2.json": "f3959dac70f613a271ceefe3faeb1f7ed39ac9d847bc6ada700721912294d338",
		},
		Runs: []AbandonDeliveryRun{
			// W3′ F.4/F.5 on A2: the node daemon had executed each command once
			// first, so the CLI exited 1 "not pending"; the daemon restored.
			{Name: "retire", Command: "checkpoint-recovery-deliver", ReceiptSHA256: "aaa03245a6bc78e3b00fd6158a464bd8a58710a4dc393718c9e73d476ed2c72a",
				ConfigSHA256: "e57aa61a29c02610be1272161c89ce6efc354a37696a8f4c0800a5dcab964b28", NodeUnitSHA256: "ccb16955bd9ffa07af97d2b6e8ef0a22d5dd39ff4ab45495b74b7c2671d6ce36",
				ErrorSHA256: "65d1faf56ea43e9e0a43fed868b02042c64090d1e3e5e0d7cb822771ee796c8f"},
			{Name: "dispose", Command: "checkpoint-recovery-deliver", ReceiptSHA256: "97ce84254078cf591486455b2a2bf99561a74d5ca60b1e60809a1f2279115f1d",
				ConfigSHA256: "b9ea006cf7d35d1569ac6c6a65f863869af760e893cb804b032529763d8eec4b", NodeUnitSHA256: "ccb16955bd9ffa07af97d2b6e8ef0a22d5dd39ff4ab45495b74b7c2671d6ce36",
				ErrorSHA256: "383513e7246765cd48a999ee247e23ea6d4fcdf2c589fe69a2270f136fdfb190"},
			// W5 I.2 r1/r2 on B2: "node agent failed: helper probe rejected".
			{Name: "evidence-r1", Command: "checkpoint-transition-evidence", ReceiptSHA256: "41383b077f99e7036f4e4faa1ccebe8c14608d898b9c05558ef5ecc665887ab1",
				ConfigSHA256: "40ff579f77b65977624cf84fdbf1a61c12d0ca22b5cd477b59ba859dbe0d83bf", NodeUnitSHA256: "462f51641eb727e090415b2c41ad04cab32b119c560a07b1e39ad217ce141783",
				ErrorSHA256: "76fad21058497afec360c99574167b98aaf4a62acf397328c8d6785b1cd7c559", Input: "selectors-r1.json"},
			{Name: "evidence-r2", Command: "checkpoint-transition-evidence", ReceiptSHA256: "233a537f9511bfa3a4d753469309a022d40579c16095c1d2ca710ad47f297009",
				ConfigSHA256: "18e38e55c93f168446ee8a895c1166b915833996635d74ae620ba7d3250cd938", NodeUnitSHA256: "462f51641eb727e090415b2c41ad04cab32b119c560a07b1e39ad217ce141783",
				ErrorSHA256: "76fad21058497afec360c99574167b98aaf4a62acf397328c8d6785b1cd7c559", Input: "selectors-r2.json"},
		},
	},
	Quarantine: "abandoned-w5-i2",
	// M-B attempt 1 (13:16Z) saw NRestarts=6 (the 10:13Z crash loop's start
	// limit), attempt 2 NRestarts=5 after route 2's one reset-failed and
	// start (18:23:16Z); both failed/failed, Result=exit-code, status 1.
	DeadNode: &DeadNodeForm{MinRestarts: 5, MaxRestarts: 6},
}

// abandonInstallation is base with the abandoned shape: the shape's G4
// record is the bound fault record (cleared at F.3), the transition counts
// are the shape's, and nothing is pending. Without the handoff (W3c) every
// handoff field is empty; after it (W5) base's filled handoff values stay.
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
	if !a.handoffRan() {
		s.HandoffStage, s.HandoffWork, s.HandoffToolSHA256, s.HandoffConfigSHA256, s.HandoffReceiptSHA256 = "", "", "", "", ""
		s.TargetNodeUnitSHA256, s.TargetHelperUnitSHA256, s.TargetPreflightSHA256 = "", "", ""
	}
	s.Transition = a.Transition
	s.Abandon = a
	in.M5 = &s
	return &in
}

// InstallM5W3cAbandon is the M5 installation as W3c left it (stuck at F.4).
// M-A tore it down on 22 November; it is a record.
var InstallM5W3cAbandon = abandonInstallation(InstallM520261120, &w3cAbandon)

// InstallM5W5Abandon is the W2′ install as W5 left it (stopped at I.2 after
// the W4 handoff), for the M-B teardown.
var InstallM5W5Abandon = abandonInstallation(InstallM520261122, &w5Abandon)

// CurrentM5Abandon is what lab-m5-teardown --abandon binds.
var CurrentM5Abandon = InstallM5W5Abandon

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
	checks := []struct{ rel, kind, sha string }{
		{w, "dir", ""},
		{fleet + "/" + a.Owner + ".json", "file", ""},
		{fleet + "/" + a.ResumeOp + ".json", "file", ""},
		{w + "/checkpoint-artifacts/" + a.Checkpoint + ".ownership.json", "file", a.OwnershipFileSHA256},
		{w + "/checkpoint-artifacts/" + a.Checkpoint + "/manifest.json", "file", a.ManifestSHA256},
	}
	records := map[string]bool{}
	for _, r := range a.ResumeRecords {
		records[w+"/"+r] = true
		checks = append(checks, struct{ rel, kind, sha string }{w + "/" + r, "file", ""})
	}
	if len(records) == 0 {
		return fmt.Errorf("refusing: the abandon shape %s binds no resume record", a.Name)
	}
	for _, c := range checks {
		if err := need(c.rel, c.kind, c.sha); err != nil {
			return err
		}
	}
	// The resume left exactly its bound records; the retirement and the
	// disposal are named by no path on the helper (their records are keyed
	// by the resume).
	for rel := range inv {
		if !under(rel, w) || records[rel] {
			continue
		}
		base := filepath.Base(rel)
		if strings.Contains(rel, a.ResumeOp) || strings.Contains(rel, a.Retirement) || (a.Disposal != "" && strings.Contains(rel, a.Disposal)) {
			return fmt.Errorf("refusing: a record names the resume, the retirement or the disposal beyond the bound shape: %s (abandon %s, %s)", rel, a.Name, base)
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
