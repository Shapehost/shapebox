package m3teardown

// The r4 abandon mode: the teardown of one installation a window left in a
// state the success path refuses, by exactly one enumerated shape
// (AbandonSpec) and nothing else. Three shapes are known.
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
// W3PP-E4 (runbook "M-C: abandon teardown of the W3″-stuck installation",
// 27 November, kind AbandonSuspending). W3″ stopped at E.4 on the W2″
// install: the suspend's PUT /snapshot/create outlived the session's 2 s
// client timeout after Pause (PR #784), so the source guest stays paused, the
// helper keeps the suspend intent with no receipt, and the checkpoint stays
// suspending for good; the user chose a REV_S4 re-freeze with the fix. Bound:
//
//   - the CP: the machine desired suspended, observed running, on its create
//     operation, its reservation with nothing released, the checkpoint
//     suspending (no suspend receipt) with its reservation; no attempt,
//     retirement, disposal or policy; TransitionState one checkpoint, not
//     retired, nothing else;
//   - the helper: the owner's launch records, the retained intent decoded
//     equal to the CP's suspend command, the empty capture directory and
//     Firecracker's two snapshot outputs in the jail, and no other path
//     naming the checkpoint or the suspend (m5_abandon_suspending.go);
//   - the live paused VMM until r4's own helper stop, which fences it
//     (m5_abandon_live.go);
//   - no handoff, no delivery stage and no G4 record (F.0-F.5 and H never
//     ran): release A3 alone, every installed file at the installer's bytes,
//     no lab stage at all.
//
// W5PPP-I5 (runbook "M-D: abandon teardown of the W5‴-stuck installation",
// 30 November, kind AbandonTransitioning). W5‴ stopped at I.5 on the W2‴
// install (docs/reports/m5-lab02-w5ppp-2026-11-30.md, PR #869; diagnosis
// docs/reports/m5-w5ppp-i5-diagnosis-2026-11-30.md, PR #870): the admitted
// transition 8f6031a3… was granted, the node journaled its intent, and the
// helper's guarded transition boot prepared everything (the payload copy,
// the staged network allocation, the runtime cgroup, prepared.json) and
// then refused in its spawn guard, before the jailer started. No typed
// settlement accepts that state at REV_S4 (D2), so the checkpoint stays
// transitioning for good. Bound:
//
//   - the CP: machine running/resuming on the transition's resume, its
//     reservation with nothing released, the checkpoint transitioning with
//     its reservation, W3‴'s retired and disposed resume 620316c8…, the
//     transition's own resume attempt (3,648 MiB copy hold), W5‴'s policy and
//     preparation (both expired) and its admitted attempt with its launch
//     preparation issued (expired), one expired grant, no result,
//     lifecycle, owner observation or cancellation (m5_abandon_transition.go);
//   - the helper: the owner's records exactly (the quarantine allowlist of
//     everything that names the transition), its v3 transition_claimed
//     ownership decoded, the stopped source jail, the empty runtime cgroup
//     until r4's helper stop, and the one staged pool allocation, which r4
//     releases with the product's own Close after that stop (02n) because
//     neither the drain verifier nor network-recover accepts or releases one
//     (m5_abandon_staged.go);
//   - the handoff (W4‴) and the delivery stage (W3‴, W5‴) as the success
//     path binds them.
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
	// AbandonSuspending is W3″'s E.4 shape: machine desired suspended and
	// observed running on its create operation, the checkpoint suspending
	// with no suspend receipt, the source VMM still running paused, no
	// predecessor (F), no handoff (H) and no lab stage.
	AbandonSuspending AbandonKind = "suspending"
	// AbandonTransitioning is W5‴'s I.5 shape: machine running/resuming on
	// the admitted transition, the checkpoint transitioning, the transition
	// granted (expired) and prepared on the helper but never spawned, its
	// staged network allocation and empty runtime cgroup left behind, after
	// a retired and disposed F.3 resume and the W4‴ handoff.
	AbandonTransitioning AbandonKind = "transitioning"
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

	// The suspending shape (AbandonSuspending, w3pp-e4; runbook M-C).
	// SuspendCommand is the suspend command the CP issued (checkpoint-1.json
	// suspend_command), which the retained intent must decode to exactly.
	SuspendCommand string
	// OwnerRecords are the owner-relative records of its launch, exactly the
	// entries of persistent-ownership/.
	OwnerRecords []string
	// SnapshotMemoryBytes is the jail's checkpoint-<id>-memory.bin size (the
	// guest's MemoryMiB, exactly); SnapshotStateMaxBytes bounds its state.bin
	// (CaptureCheckpoint's 64 MiB limit).
	SnapshotMemoryBytes   int64
	SnapshotStateMaxBytes int64
	// LiveVMM is the live paused source VMM accepted until r4's helper stop
	// (m5_abandon_live.go); nil for the shapes whose VMM had exited.
	LiveVMM *LiveVMMForm
	// Cold is the post-reset form (w3pp-e4-cold only, m5_cold.go): the
	// shape after a host reboot, the lab filesystem attached read-only by
	// plan; nil for the shapes torn down on their installation boot.
	Cold *ColdForm
	// Launch is the transitioning shape's transition (w5ppp-i5 only,
	// m5_abandon_transition.go): its CP rows, what the helper prepared, and
	// the staged pool allocation r4 releases at 02n; nil for every other
	// shape.
	Launch *TransitionLaunchForm
}

// stagesRan is whether the shape's windows made the lab stages (the F.0
// delivery stage and the F.2 G4 record): W3c and W5 did, W3″ stopped before.
func (a *AbandonSpec) stagesRan() bool { return a.Kind != AbandonSuspending }

// handoffRan is whether the shape's installation went through the W4
// handoff (the success path's handoff binding then holds unchanged).
func (a *AbandonSpec) handoffRan() bool {
	return a.Kind == AbandonRetryable || a.Kind == AbandonTransitioning
}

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
	// Passed is a run whose CLI exited 0 with its typed output (W3‴'s F.4 and
	// F.5, W5‴'s I.2 and I.3): its output.json is OutputSHA256 (OutputBytes)
	// and its error.txt empty. A run that is not Passed is M-B's form: the
	// CLI exited 1, output.json empty, error.txt ErrorSHA256.
	Passed       bool
	OutputSHA256 string
	OutputBytes  int64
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
	// The transition section (M-D): every preparation and every transition
	// attempt, whatever its state, with each attempt's grants, lifecycle,
	// owner observations and cancellations. Empty for every earlier shape.
	Preparations       []AbandonPreparation       `json:"transition_preparations"`
	TransitionAttempts []AbandonTransitionAttempt `json:"transition_attempts"`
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

// AbandonPreparation is one checkpoint_transition_preparations row: what it
// names, whether it has expired at the read, and whether the node accepted it.
type AbandonPreparation struct {
	ID             string `json:"id"`
	Checkpoint     string `json:"checkpoint_id"`
	Machine        string `json:"machine_id"`
	Node           string `json:"node_id"`
	Policy         string `json:"policy_id"`
	ArtifactPolicy string `json:"artifact_policy_id"`
	EvidenceSHA256 string `json:"evidence_sha256"`
	Expired        bool   `json:"expired"`
	Accepted       bool   `json:"node_accepted"`
}

// AbandonTransitionAttempt is one checkpoint_transition_attempts row: its
// preparation, policy and transition, whether it holds a result, whether its
// launch preparation was issued and has expired at the read, whether its
// admission was recorded, its grants (execution digests, and how many are
// unexpired), and how many lifecycle, owner observation and cancellation rows
// name it.
type AbandonTransitionAttempt struct {
	Op                       string   `json:"operation_id"`
	Preparation              string   `json:"preparation_id"`
	Policy                   string   `json:"policy_id"`
	TransitionID             string   `json:"transition_id"`
	Result                   bool     `json:"result_recorded"`
	Completed                bool     `json:"completed"`
	LaunchPreparationIssued  bool     `json:"launch_preparation_issued"`
	LaunchPreparationExpired bool     `json:"launch_preparation_expired"`
	Admitted                 bool     `json:"admission_recorded"`
	Grants                   []string `json:"grants"`
	GrantsUnexpired          int      `json:"grants_unexpired"`
	Lifecycle                int      `json:"lifecycle"`
	OwnerObservations        int      `json:"owner_observations"`
	Cancellations            int      `json:"cancellations"`
	// The node's command receipt (machine_command_receipts, its primary key
	// the operation): the assignment and command digest the node
	// acknowledged ("" when none).
	ReceiptAssignment    string `json:"command_receipt_assignment_id"`
	ReceiptCommandSHA256 string `json:"command_receipt_sha256"`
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
   FROM checkpoint_transition_policies o),'[]'::json),
 'transition_preparations', COALESCE((SELECT json_agg(json_build_object('id',p.id,'checkpoint_id',p.checkpoint_id,'machine_id',p.machine_id,'node_id',p.node_id,'policy_id',p.policy_id,'artifact_policy_id',p.artifact_policy_id,'evidence_sha256',p.evidence_sha256,
   'expired',p.expires_at<=clock_timestamp(),'node_accepted',EXISTS(SELECT 1 FROM checkpoint_transition_preparation_acceptances x WHERE x.preparation_id=p.id)) ORDER BY p.id)
   FROM checkpoint_transition_preparations p),'[]'::json),
 'transition_attempts', COALESCE((SELECT json_agg(json_build_object('operation_id',t.operation_id,'preparation_id',t.preparation_id,'policy_id',t.policy_id,'transition_id',t.transition_id,'result_recorded',t.result IS NOT NULL,'completed',t.completed_at IS NOT NULL,
   'launch_preparation_issued',t.preparation_request IS NOT NULL,'launch_preparation_expired',COALESCE((t.preparation_request->>'expires_at')::timestamptz<=clock_timestamp(),false),'admission_recorded',t.admitted_from IS NOT NULL,
   'grants',COALESCE((SELECT json_agg(g.execution_sha256 ORDER BY g.execution_sha256) FROM checkpoint_transition_execution_grants g WHERE g.operation_id=t.operation_id),'[]'::json),
   'grants_unexpired',(SELECT count(*) FROM checkpoint_transition_execution_grants g WHERE g.operation_id=t.operation_id AND g.expires_at>clock_timestamp()),
   'lifecycle',(SELECT count(*) FROM checkpoint_transition_lifecycle l WHERE l.resume_operation_id=t.operation_id),
   'owner_observations',(SELECT count(*) FROM checkpoint_transition_owner_observations w WHERE w.resume_operation_id=t.operation_id),
   'cancellations',(SELECT count(*) FROM checkpoint_transition_cancellations c WHERE c.resume_operation_id=t.operation_id),
   'command_receipt_assignment_id',COALESCE((SELECT r.assignment_id FROM machine_command_receipts r WHERE r.operation_id=t.operation_id),''),
   'command_receipt_sha256',COALESCE((SELECT r.command_sha256 FROM machine_command_receipts r WHERE r.operation_id=t.operation_id),'')) ORDER BY t.operation_id)
   FROM checkpoint_transition_attempts t),'[]'::json)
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
			Preparations:           []AbandonPreparation{},
			TransitionAttempts:     []AbandonTransitionAttempt{},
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
			Preparations:           []AbandonPreparation{},
			TransitionAttempts:     []AbandonTransitionAttempt{},
		}
	case AbandonTransitioning:
		if a.Launch == nil {
			break
		}
		return transitioningCP(a, policies)
	case AbandonSuspending:
		// The suspend was admitted and its command issued, never received:
		// the machine stays observed running on its create operation, its
		// reservation holds compute and disk, the checkpoint holds its
		// reservation; nothing of F ran.
		return AbandonCP{
			Machines:               []AbandonMachine{{ID: a.Machine, Desired: "suspended", Observed: "running", CurrentOp: a.Owner, Generation: a.MachineGeneration, Node: a.Node}},
			MachineReservations:    []AbandonMachineHold{{Machine: a.Machine, VCPUs: a.VCPUs, MemoryMiB: a.MemoryMiB, DiskMiB: a.MachineDiskMiB}},
			Checkpoints:            []AbandonCheckpoint{{ID: a.Checkpoint, Machine: a.Machine, State: "suspending", Source: a.Owner, SuspendOp: a.SuspendOp}},
			CheckpointReservations: []AbandonCheckpointHold{{Checkpoint: a.Checkpoint, DiskMiB: a.CheckpointMiB}},
			Attempts:               []AbandonAttempt{},
			Retirements:            []AbandonRetirement{},
			OpenRetirements:        []AbandonRetirement{},
			OpenDisposals:          []AbandonDisposal{},
			Policies:               policies,
			Preparations:           []AbandonPreparation{},
			TransitionAttempts:     []AbandonTransitionAttempt{},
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

// w3ppAbandonTransition is the W2″ install's whole run for the W3″ shape (its
// own database ac_m5_4a3825f4b439, fresh at W2″): E.4's checkpoint 1189de3d…,
// suspending, and nothing else (no resume, retirement, disposal, transition
// row, preparation or cancellation; holds-g 16:41:25Z).
var w3ppAbandonTransition = TransitionState{Checkpoints: 1, CheckpointsNotRetired: 1}

// w5pppAbandonTransition is the W2‴ install's whole run for the W5‴ shape
// (its own database ac_m5_fb8193ae1888, fresh at W2‴; holds-i5stop
// 17:23:59Z and holds-close 17:34:16Z, equal). Rows by step:
//
//	checkpoints           1: W3‴'s E.4 source 85953374… (transitioning)
//	resume_attempts       2: W3‴'s F.3 resume 620316c8… (retired, disposed)
//	                         and I.4's admission 8f6031a3… (the transition's
//	                         resume, 3,648 MiB copy hold)
//	resume_retirements    1: F.4 ec1e0391… (completed, one execution)
//	resume_disposals      1: F.5 e0dc89b1… (completed, one execution)
//	transition_attempts   1: I.4 8f6031a3…, incomplete (no result: the
//	                         launch refused before spawn and nothing settled it)
//	preparations          1: I.3 5bd009e8… (expired 17:32:06Z)
//	grants                1: I.5 d9388bde… (expired 17:23:47Z; not counted)
//	lifecycle 0, owner observations 0, cancellations 0
var w5pppAbandonTransition = TransitionState{Checkpoints: 1, CheckpointsNotRetired: 1, ResumeAttempts: 2, ResumeRetirements: 1, ResumeDisposals: 1,
	TransitionAttempts: 1, TransitionAttemptsOpen: 1, Preparations: 1}

// abandonTransitionSettled is transitionSettled with exactly the abandoned
// checkpoint open, and as many incomplete retirements and incomplete
// transition attempts as the shape binds (only w5ppp-i5 binds one attempt).
func abandonTransitionSettled(t TransitionState) error {
	want := m5Abandon().Transition
	if t.CheckpointsNotRetired != 1 || t.ResumeRetirementsOpen != want.ResumeRetirementsOpen || (want.TransitionAttemptsOpen != 0 && t.TransitionAttemptsOpen != want.TransitionAttemptsOpen) {
		return fmt.Errorf("refusing: the abandon mode tears down exactly one unretired checkpoint with %d incomplete retirement(s) and %d incomplete transition attempt(s) (found checkpoints_not_retired=%d resume_retirements_incomplete=%d transition_attempts_incomplete=%d)",
			want.ResumeRetirementsOpen, want.TransitionAttemptsOpen, t.CheckpointsNotRetired, t.ResumeRetirementsOpen, t.TransitionAttemptsOpen)
	}
	t.CheckpointsNotRetired, t.ResumeRetirementsOpen = 0, 0
	if want.TransitionAttemptsOpen != 0 {
		// Only the transitioning shape binds an incomplete attempt; every
		// other shape refuses one through transitionSettled.
		t.TransitionAttemptsOpen = 0
	}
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

// w3ppAbandon is the W3″-stuck shape of the W2″ install (runbook M-C), every
// value from the W3″ evidence (m5-lab02-w3pp-20261127: holds-g 16:41:25Z for
// the CP rows, checkpoint-1.json for the suspend command, runtime-g and
// state-g 16:41:2xZ for the VMM, the fleet and the owner's records; report
// docs/reports/m5-lab02-w3pp-2026-11-27.md, PR #782).
var w3ppAbandon = AbandonSpec{
	Name:              "w3pp-e4",
	Kind:              AbandonSuspending,
	Machine:           "18e165293dc108eebe67b43ae7f0e966",
	Node:              "0eabb6edc0672556cb4795cbfb0a2277",
	MachineGeneration: 1,
	VCPUs:             1,
	MemoryMiB:         1024,
	MachineDiskMiB:    3584,
	Checkpoint:        "1189de3d0c794ec624593da772dc2cd2",
	SuspendOp:         "7faf37bd7b187cfb0e5e26c2032c681f",
	CheckpointMiB:     10944,
	// The machine's create operation, which owns the disks (generation 1).
	Owner: "833f57058976630f998b5fa73aa01e71",
	// checkpoint-1.json suspend_command, byte for byte as vmctl printed it
	// (key order is not bound; every key and value is).
	SuspendCommand: w3ppSuspendCommand,
	// runtime-g-op: fleet/<owner>/persistent-ownership holds these two.
	OwnerRecords: []string{
		"persistent-ownership/833f57058976630f998b5fa73aa01e71.launched.json",
		"persistent-ownership/833f57058976630f998b5fa73aa01e71.prepared.json",
	},
	// The guest's 512 MiB (suspend_command resources.memory_mib); the state
	// file is bounded as CaptureCheckpoint bounds it.
	SnapshotMemoryBytes:   512 << 20,
	SnapshotStateMaxBytes: 64 << 20,
	// The jail's run disks are verified in place at the plan's digest; their
	// sizes are the source's (resources.disk_mib 3072 = root 2048 + data
	// 1024, the W3c and W5 manifests' sizes for the same candidate). No
	// manifest exists, so no artifact digest is bound.
	Artifacts: map[string]AbandonArtifact{
		"root.ext4": {Bytes: 2147483648},
		"data.ext4": {Bytes: 1073741824},
	},
	Policies:   []AbandonPolicy{},
	Transition: w3ppAbandonTransition,
	Quarantine: "abandoned-w3pp-e4",
	// state-g / runtime-g (16:41:2xZ): the one VMM, paused since E.4.
	LiveVMM: &LiveVMMForm{
		PID:        5890,
		StartTicks: 1826518,
		UID:        200000,
		GID:        200000,
		Cgroup:     "/system.slice/agents-cloud-helper.service/persistent/833f57058976630f998b5fa73aa01e71",
		Cmdline: []string{"/firecracker", "--id", "833f57058976630f998b5fa73aa01e71", "--start-time-us", "18265188065", "--start-time-cpu-us", "1173",
			"--parent-cpu-time-us", "628", "--api-sock", "/api.socket"},
		Netns:     "ac-persistent-833f57058976630f998b5fa73aa01e71",
		HeldClaim: "833f57058976630f998b5fa73aa01e71",
	},
}

// w3ppSuspendCommand is checkpoint-1.json's suspend_command (W3″ E.4, the
// command the CP issued at 16:32:26.163986Z), keys sorted.
const w3ppSuspendCommand = `{"checkpoint_id":"1189de3d0c794ec624593da772dc2cd2","compatibility":{"architecture":"amd64","cpu_fingerprint_sha256":"c10eec982c4fd8684673b68e27ee682abee6ed5e4e3f0378d2b595cd98932564","device_layout_sha256":"48f691b3d96e2c1a854813c76af29e945423f4f09de251164db389e60fd2c8aa","firecracker_version":"Firecracker v1.16.0","host_boot_id":"462f4777-1321-45d4-9d3e-eb7388c580bf","host_id":"885937bf620a80b1eb3ace8c130d66d8c07ce16ee2c54a7d153a225887d6a71a","host_kernel":"6.8.0-151-generic #151-Ubuntu SMP PREEMPT_DYNAMIC Wed Nov 11 01:28:36 UTC 2026","jailer_version":"Jailer v1.16.0","microcode_fingerprint_sha256":"e0b0c46d97b96b1f45582de465b42a2e10cf38a169d30b2a9e51f73517ad7e5a"},"issued_at":"2026-11-27T16:32:26.163986Z","network":{"agent_epoch":"ef015a2be7f347af5ce46aa9ad136f12","config":{"gateway":"10.252.0.5","gateway_mac":"52:3c:0d:e6:0e:bc","guest_cidr":"10.252.0.6/30","mac":"06:00:fc:00:01:02","slot":1},"ifindex":2,"rebind_sequence":0},"resources":{"disk_mib":3072,"memory_mib":512,"overhead_mib":512,"pids_max":64,"snapshot_mib":512,"vcpus":1,"version":1},"source":{"artifact_policy_id":"01dc1c422b0bed1c496f72404db9af11","assignment_epoch":1,"assignment_id":"892348997a376fedcc61cd84455fa350","data_disk_sha256":"93016547743b9765a209c4634e29a80074b6d842d4a900d41fe0599d337aef17","disk_owner_operation_id":"833f57058976630f998b5fa73aa01e71","firecracker_sha256":"9b15fcdc63f95262c40c9eacfb510fca4353b567dd7624086f759982158efa61","generation":1,"guest_boot_id":"29f1c98f-7b48-4869-979f-c29eafb614a0","jailer_sha256":"86314fcb7754e21ab7c05704188985932c3688b2fe27976b1de4434373d8fc33","kernel_sha256":"e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2","machine_id":"18e165293dc108eebe67b43ae7f0e966","network_mode":"restricted_ipv4_egress","node_generation_sha256":"b06b2a428c1edd18b41c5b4a73b81d99d0489a482d3d904901535be1654fa4b0","node_id":"0eabb6edc0672556cb4795cbfb0a2277","profile_sha256":"5a4a1b3cf011b7c5f3429f55ec3c7c0350eba122c64e9edaa92fb52c91fe60a6","project_id":"ff3df6737f6276d8fd796c24c52bba84","rootfs_sha256":"5b763472c8c33b758b2d78b9ae3589921b061b3d0d514c0e5c3117f86aee8521","runtime_profile_sha256":"0881026eb8e87a5595f6368f9b9a7d19bbda69e117e38999cdffbd4535ac44c1","start_command_sha256":"dd7223d203f568afd1e94ae6dc101477c744a59b26bbe1a3fad40e0914330a9d","start_operation_id":"833f57058976630f998b5fa73aa01e71","suspend_command_sha256":"","suspend_operation_id":"7faf37bd7b187cfb0e5e26c2032c681f"},"version":1}`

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
	if !a.stagesRan() {
		// W3″ made no delivery stage and set no fault: no stage and no G4
		// record is bound (each must be absent, abandonNoStages).
		s.DeliveryStage, s.DeliveryToolSHA256 = "", ""
		s.FaultCheckpoint, s.FaultOwner = "", ""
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

// InstallM5W3ppAbandon is the W2″ install as W3″ left it (stopped at E.4,
// the suspend stuck suspending with the source VMM paused), for the M-C
// teardown.
var InstallM5W3ppAbandon = abandonInstallation(InstallM520261127, &w3ppAbandon)

// w3ppColdAbandon is the W3″-stuck shape after the lab host's reset of 28
// November 12:10:28Z (runbook "M-C post-reset route"; m5-obs-reboot,
// docs/reports/m5-lab02-mc-2026-11-28.md, evidence manifest 87eb441d…): the
// same open rows, owner, intent, capture and jail as w3ppAbandon, with no
// live VMM (it died with boot 462f4777…) and the lab filesystem attached
// read-only by plan on the coordinator-accepted boot (m5_cold.go
// AcceptBoot: a185ab02… was the first, retired by the lab host's power loss
// of 28 November 17:28:26Z).
var w3ppColdAbandon = func() AbandonSpec {
	a := w3ppAbandon
	a.Name = "w3pp-e4-cold"
	// Never created: the read-only lab filesystem is not changed (no 02q);
	// plan still refuses a directory of this name.
	a.Quarantine = "abandoned-w3pp-e4-cold"
	a.OwnerRecords = append([]string(nil), w3ppAbandon.OwnerRecords...)
	a.Artifacts = map[string]AbandonArtifact{}
	for k, v := range w3ppAbandon.Artifacts {
		a.Artifacts[k] = v
	}
	a.Policies = []AbandonPolicy{}
	a.LiveVMM = nil
	a.Cold = &ColdForm{
		// The jail's runtime ID (W3″ runtime-g: the VMM ran as 200000).
		RuntimeUID: 200000,
		RuntimeGID: 200000,
		// The live VMM's pool claim (the owner), recorded active when the
		// host reset; nothing released it.
		HeldClaim: "833f57058976630f998b5fa73aa01e71",
		// M-C r2 susp-a (08:26:56Z): suspend_intent size=2451,
		// jail_snapshot state_bytes=14749.
		SuspendIntentBytes: 2451,
		SnapshotStateBytes: 14749,
		// The user's reviewed decision of 30 November accepts losing the
		// lab image's contents (m5_cold_loss.go): MC-R r2's attach route
		// refused the lab XFS log.
		AcceptLoss: true,
	}
	return a
}()

// w3ppColdAttachAbandon is the attach route of the same post-reset shape:
// r4 bc5c119c's binding (#814), which MC-R r2 ran on 29 November and whose
// plan refused the lab XFS log. It is a record, never selected by the
// command; its tests keep the read-only attach (coldAttach, coldRelease) and
// its release check covered.
var w3ppColdAttachAbandon = func() AbandonSpec {
	a := w3ppColdAbandon
	a.OwnerRecords = append([]string(nil), w3ppColdAbandon.OwnerRecords...)
	a.Artifacts = map[string]AbandonArtifact{}
	for k, v := range w3ppColdAbandon.Artifacts {
		a.Artifacts[k] = v
	}
	a.Policies = []AbandonPolicy{}
	c := *w3ppColdAbandon.Cold
	c.AcceptLoss = false
	a.Cold = &c
	return a
}()

// w5pppAbandon is the W5‴-stuck shape of the W2‴ install (runbook M-D),
// every value from the W3‴, W4‴ and W5‴ evidence (m5-lab02-w5ppp-20261130:
// holds-i5stop 17:23:59Z and holds-close 17:34:16Z for the CP rows,
// checkpoint-i5stop.json for the transition command's manifest,
// runtime-i5stop 17:24:00Z for the fleet, the ownership records and the
// runtime cgroup, chain/r1/files/command-hash.json and admit.json; the W3‴
// report's F.4/F.5 values and ownership-i2a for the retired resume and the
// store; the W4‴ report for the handoff backups; reports PR #869 and the
// diagnosis PR #870).
var w5pppAbandon = AbandonSpec{
	Name:              "w5ppp-i5",
	Kind:              AbandonTransitioning,
	Machine:           "32e8d6cd553ac6d373f776401257c321",
	Node:              "e316599210fc843bb25cb386148ce1d0",
	MachineGeneration: 3,
	VCPUs:             1,
	MemoryMiB:         1024,
	MachineDiskMiB:    3584,
	Checkpoint:        "85953374cbc838f3298516bfaba61ff1",
	SuspendOp:         "b263bfd883c46d8509cfbda7e7d1edf3",
	CheckpointMiB:     7296,
	// W3‴'s F.3 resume, retired at F.4 and disposed at F.5 (the W3‴
	// report's RETIRE_OP and DISPOSE_OP with their command hashes).
	ResumeOp:             "620316c82f3392c70a8b6dadf280feee",
	Retirement:           "ec1e0391882a227da43b5b37fa615bfa",
	RetirementCommandSHA: "aaca4e98ca018555ce593679a1c51866a034cae06baafcecee2207d62fb0644a",
	Disposal:             "e0dc89b1c16050def38f876e5f88efb7",
	DisposalCommandSHA:   "cd3377f1ffea4ba62498ae144419abac937503314b93e41bf489596c911517f8",
	DisposalCopyMiB:      3648,
	// The machine's create operation, which owns the disks (the source).
	Owner: "4e17ad4dd623897b8245f42335ccc7c9",
	// The claim rewrote the ownership record (v3 transition_claimed): no
	// printed hash exists, so plan decodes it (checkTransitionOwnership).
	// The manifest is unchanged since E.4 (ownership-i2a: file sha256 =
	// manifest_sha256 614ff707…).
	ManifestSHA256: "614ff7074d0e493df894eb9cfa942bd0e0f3bdacedd0996cbc86e9a763976704",
	// ownership-i2a: the retired resume's six records.
	ResumeRecords: []string{
		"checkpoint-resume-disposals/620316c82f3392c70a8b6dadf280feee.json",
		"checkpoint-resume-retirements/620316c82f3392c70a8b6dadf280feee.json",
		"persistent-checkpoints/620316c82f3392c70a8b6dadf280feee.resume-disposed.json",
		"persistent-checkpoints/620316c82f3392c70a8b6dadf280feee.resume-intent.json",
		"persistent-checkpoints/620316c82f3392c70a8b6dadf280feee.resume-retired.json",
		"persistent-checkpoints/620316c82f3392c70a8b6dadf280feee.resume-retirement-intent.json",
	},
	// runtime-i5stop: persistent-ownership holds the source's launch records
	// and the transition's prepared record (launched=0 for 8f6031a3…).
	OwnerRecords: []string{
		"persistent-ownership/4e17ad4dd623897b8245f42335ccc7c9.launched.json",
		"persistent-ownership/4e17ad4dd623897b8245f42335ccc7c9.prepared.json",
		"persistent-ownership/8f6031a36244d5309715b25455eb6fdf.prepared.json",
	},
	// checkpoint-i5stop.json resume_command.checkpoint_transition.manifest
	// artifacts (state.bin, 14,749 B, is archived).
	Artifacts: map[string]AbandonArtifact{
		"root.ext4":  {Bytes: 2147483648, SHA256: "026e9a53fc02291b2be28381133ad04ff47ed2e3226eaa1399a29ee468b629f2"},
		"data.ext4":  {Bytes: 1073741824, SHA256: "29f7581b8c5e0985822e30566bc14979b21736142d8a3e12643f6111da2329bb"},
		"memory.bin": {Bytes: 536870912, SHA256: "baea4885c17b55bf9ed2e9b1d211ab2c6be25cd2eff842bd5980f7e6c2163255"},
	},
	// W5‴ I.1 (holds-i5stop TRANSITION-POLICIES): approved 17:18:19Z, never
	// revoked, expires 21:17:13Z; M-D plans after it expired. I.3's one
	// preparation names it.
	Policies: []AbandonPolicy{{
		ID: "dede2aeaa6ab407ab39518e38b64d284", Pool: "lab", SHA256: "8de12d2245519c2d3f60b5762ed77164c708f3c603c96809e3f607752cc51dc7",
		Source: "e126d95ea07d78147ed6d1f347b725a03aa1a0a4be8fea1dc24082a5c86b0c11", Target: "189d711039c541ff638be63161423bca9db87fbfbd2a5a637a9762842b49058f",
		NotBefore: "2026-11-30T17:17:13Z", ExpiresAt: "2026-11-30T21:17:13Z", Expired: true, Preparations: 1,
	}},
	Transition: w5pppAbandonTransition,
	// W4‴'s receipt backups (runs/handoff/source-0..2): NODE_UNIT_A4, the
	// A4 helper unit and the A4 preflight.json.
	HandoffBackups: map[string]string{
		UnitDir + "/" + NodeUnit:       "ff72668b57a83d530d46d9ad31571e8c710aa519d7b34cd0882ecb9bac8fad95",
		UnitDir + "/" + HelperUnit:     "b2001d749e300b69ab9bbbb7ac329a68d41ef8bf75fac763cdfe98110a1dab51",
		ConfigRoot + "/preflight.json": "10d4109e85c14ce9b25e81df658aee28caf16c2cdf2d1d3f520ed01a53d0f0f9",
	},
	// The delivery stage exactly (coordinator decision 3, as M-B): W3‴'s F.4
	// and F.5 and W5‴'s I.2, I.3 and I.5 runs, each restored. Every value is
	// what deliver.sh printed (W3‴ deliver-{retire,dispose}/output.txt, W5‴
	// chain/r1/qga/deliver-{evidence,accept,launch}-r1/output.txt): the
	// receipt's bytes between "== receipt.json" and "receipt_stage=" (cat
	// of the file, its own final newline), delivery_config_sha256, the
	// output.json and error.txt digests; NODE_UNIT_SHA of each payload.
	Delivery: &AbandonDelivery{
		// W5‴'s one upload (04-upload-selectors, 5,216 B).
		Inputs: map[string]string{"selectors-r1.json": "b20ca5a758510adc4241f5a43dc783c033cf60109381c1e542acb2efc0dafe03"},
		Runs: []AbandonDeliveryRun{
			{Name: "retire", Command: "checkpoint-recovery-deliver", ReceiptSHA256: "d5ddd53187bb5cf8ee3e2b931a5019d67e883e01c0fb43baa20e3e7da5040925",
				ConfigSHA256: "7e092eb0eae7616dde61f1b0a0aec004a134a5729553b7c308b027ca6343e7f5", NodeUnitSHA256: "ff72668b57a83d530d46d9ad31571e8c710aa519d7b34cd0882ecb9bac8fad95",
				ErrorSHA256: emptySHA256, Passed: true, OutputSHA256: "d80ef1cc9fd7c70f959003c19d7004e2bbd077c145452c1b1134e60ab475dd6e", OutputBytes: 202},
			{Name: "dispose", Command: "checkpoint-recovery-deliver", ReceiptSHA256: "142e7634ac3cb434206df25e83f92210f67aa71bc87779068cbcfccf16851726",
				ConfigSHA256: "c1a5932fc6bb02b555c7b0ec89a9a772aea18abdb8bf527c07bc9c2f7175aeaf", NodeUnitSHA256: "ff72668b57a83d530d46d9ad31571e8c710aa519d7b34cd0882ecb9bac8fad95",
				ErrorSHA256: emptySHA256, Passed: true, OutputSHA256: "ccb8182e0e54c92c11fddceff6341528ce2b484f680d9871295b5f7c6b4a7381", OutputBytes: 200},
			{Name: "evidence-r1", Command: "checkpoint-transition-evidence", ReceiptSHA256: "9279f4f8387c62e06468818e7b5d26e523842f4cc3515da21b60d00f7cf507e6",
				ConfigSHA256: "84435d12c528daac4426fd7609a6682f52f1014f819a976bb031391de36d84b2", NodeUnitSHA256: "2eb6fa9552eae1c3886247798a10e3497c578cfc036f5b410f2f6001c9640446",
				ErrorSHA256: emptySHA256, Input: "selectors-r1.json", Passed: true, OutputSHA256: "ca5aeeacc936426db3a1575937bd7e00589d3d202be15f65ce230b074baf850c", OutputBytes: 13085},
			{Name: "accept-r1", Command: "checkpoint-transition-accept", ReceiptSHA256: "cc0233a985654e27fdb4e43344b4a6f746f8525dc251d3d8916ff60769989af2",
				ConfigSHA256: "71515ab026a304f2bcaf081405eb6731581af0d06fb4feea565fddd789459a30", NodeUnitSHA256: "2eb6fa9552eae1c3886247798a10e3497c578cfc036f5b410f2f6001c9640446",
				ErrorSHA256: emptySHA256, Passed: true, OutputSHA256: "5409f86f58d8d15f6b37e7856f00b1f2e25713091b93381909164928bbab8c75", OutputBytes: 13306},
			// I.5: "node agent failed: helper probe rejected", the CLI's exit 1.
			{Name: "launch-r1", Command: "checkpoint-transition-resume", ReceiptSHA256: "178254f52a943b6e48822de314ec728af04d88373fdbfe59ccb5776319aa40c7",
				ConfigSHA256: "6b4fd20434a7cba7a0ede19eb5f277bd00082052458462019489579faf9b57c3", NodeUnitSHA256: "2eb6fa9552eae1c3886247798a10e3497c578cfc036f5b410f2f6001c9640446",
				ErrorSHA256: "76fad21058497afec360c99574167b98aaf4a62acf397328c8d6785b1cd7c559"},
		},
	},
	Quarantine: "abandoned-w5ppp-i5",
	Launch: &TransitionLaunchForm{
		Op:           "8f6031a36244d5309715b25455eb6fdf",
		TransitionID: "4644adcbc930e860dc6cc5cacd5801e7",
		// holds-i5stop ATTEMPTS additional_disk_mib (OPEN-HOLDS resume_copy_mib).
		CopyMiB:             3648,
		Preparation:         "5bd009e80a39410af73e9e83e9a009b1",
		PreparationEvidence: "32d199d8a25a5438af94f338f8c44246a90a6b0f7561d5f348e1d5bf0fac755c",
		ArtifactPolicy:      "2ab8c744de7ffbf3d7269a8d7f7cd9b2",
		Grant:               "d9388bde974c059e78b6cc898eb0d52561a17e4a6c8916919d29dfe7c9528644",
		// The node's acknowledgement of the transition command (I.5's
		// prepareCheckpointResume, before the intent; diagnosis §3).
		CommandSHA256:  "e776c0d94a797674959c3d9df94d0d4d6e808c9255a32ab5d2959dba2763823a",
		Assignment:     "fdb0cbae6ab1f2d6dbc02327f990ef2e",
		ManifestSHA256: "614ff7074d0e493df894eb9cfa942bd0e0f3bdacedd0996cbc86e9a763976704",
		// ownership-i2a: v2 revision 3; ClaimTransitionResume writes
		// revision prior+1 (checkpoint/ownership_transition.go at REV_S4).
		OwnershipRevision:  4,
		PreparedBytes:      975,
		RouteBytes:         575,
		RuntimeCgroup:      "/system.slice/agents-cloud-helper.service/persistent/8f6031a36244d5309715b25455eb6fdf",
		RuntimeCgroupInode: 24035,
	},
}

// InstallM5W3ppColdAbandon is the W2″ install in the W3″-stuck shape after
// the reset, for the M-C post-reset route (its accept-loss route).
var InstallM5W3ppColdAbandon = abandonInstallation(InstallM520261127, &w3ppColdAbandon)

// InstallM5W3ppColdAttachAbandon is the attach route's record (MC-R r2).
var InstallM5W3ppColdAttachAbandon = abandonInstallation(InstallM520261127, &w3ppColdAttachAbandon)

// InstallM5W5pppAbandon is the W2‴ install as W5‴ left it (stopped at I.5:
// the transition admitted and granted, prepared on the helper, never
// spawned), for the M-D teardown.
var InstallM5W5pppAbandon = abandonInstallation(InstallM520261130, &w5pppAbandon)

// CurrentM5Abandon is what lab-m5-teardown --abandon binds (M-D, w5ppp-i5).
// M-C's InstallM5W3ppColdAbandon is a record since MC-R r4 applied (30
// November); M-B's InstallM5W5Abandon since M-B applied (23 November);
// InstallM5W3ppAbandon since the lab host's reset (28 November).
var CurrentM5Abandon = InstallM5W5pppAbandon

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
	if a.Kind == AbandonTransitioning && a.Launch != nil {
		// The owner, its route, W3‴'s retired resume's route and the
		// transition's route (the helper's fleet/<op>.json, written at I.5).
		return []string{"fleet/" + a.Owner, "fleet/" + a.Owner + ".json", "fleet/" + a.ResumeOp + ".json", "fleet/" + a.Launch.Op + ".json"}
	}
	if a.Kind == AbandonSuspending {
		// No resume ran: the owner directory and its own route.
		return []string{"fleet/" + a.Owner, "fleet/" + a.Owner + ".json"}
	}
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
	switch a.Kind {
	case AbandonSuspending:
		return suspendingShape(inv, fleet, a)
	case AbandonTransitioning:
		return transitioningShape(inv, fleet, a)
	case AbandonRetiring, AbandonRetryable:
	default:
		return fmt.Errorf("refusing: unknown abandon kind %q", a.Kind)
	}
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
	if m.M5.Cold != nil && m.M5.Cold.Loss != nil {
		// The accept-loss route: the owner, its intent, its jail and their
		// specials are in the unread image; only the rows are bound.
		m.M5.Abandon = &AbandonManifest{Name: a.Name, CP: cp, Skip: abandonSkip(a), Owner: "", Specials: []SpecialFile{}, InPlace: map[string]string{}}
		return nil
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
	if a.Kind == AbandonTransitioning {
		if err = e.transitioningPlan(ctx, m); err != nil {
			return err
		}
	}
	if a.Kind == AbandonSuspending {
		if err = e.checkSuspendIntent(m.M5.LabFS, a); err != nil {
			return err
		}
		switch {
		case a.Cold != nil && (m.M5.Cold == nil || m.M5.LiveVMM != nil):
			return errors.New("refusing: the post-reset suspending shape binds its read-only attach and no live VMM")
		case a.Cold == nil && m.M5.LiveVMM == nil:
			return errors.New("refusing: the suspending shape binds the live VMM, which plan did not bind")
		}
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
	if x.Cold != nil && x.Cold.Loss != nil {
		// The accept-loss route binds no owner subtree, special or image.
		return x.Abandon.Name == a.Name && reflect.DeepEqual(x.Abandon.CP, expectedAbandonCP(a)) && reflect.DeepEqual(x.Abandon.Skip, abandonSkip(a)) &&
			x.Abandon.Owner == "" && x.Abandon.Specials != nil && len(x.Abandon.Specials) == 0 && x.Abandon.InPlace != nil && len(x.Abandon.InPlace) == 0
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
		if err = e.forwardingUnmodifiedAfterHelperStop(ctx, m); err != nil {
			return err
		}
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
	if m.M5.Cold != nil {
		// No 02q: the read-only lab filesystem was archived as it is, the
		// owner at its workspace path (its subtree digest the plan's).
		return &AbandonReceipt{Name: m.M5.Abandon.Name, CP: m.M5.Abandon.CP, Quarantine: "", Moved: []string{}, Quarantined: m.M5.Abandon.Owner, Added: []string{}}, nil
	}
	ok, detail, err := e.readStep(stepQuarantine, "done", sha)
	var rec quarantineRecord
	if err != nil || !ok || json.Unmarshal(detail, &rec) != nil {
		return nil, errors.New("abandon quarantine record missing")
	}
	return &AbandonReceipt{Name: m.M5.Abandon.Name, CP: m.M5.Abandon.CP, Quarantine: rec.Quarantine, Moved: rec.Moved, Quarantined: rec.Quarantined, Added: rec.Added}, nil
}
