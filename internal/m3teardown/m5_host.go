package m3teardown

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
)

// TransitionState is one read-only REPEATABLE READ snapshot of the
// checkpoint transition, resume retirement and resume disposal rows. r4
// requires it to equal the installation's recorded lifecycle exactly: every
// row complete, every grant and preparation expired, every checkpoint retired
// (transitionSettled, whatever the pin says), and no G18 cancellation
// (migration 0068) at all (transitionCanceled: escalation, see M.0).
type TransitionState struct {
	Checkpoints             int `json:"checkpoints"`
	CheckpointsNotRetired   int `json:"checkpoints_not_retired"`
	ResumeAttempts          int `json:"resume_attempts"`
	ResumeRetirements       int `json:"resume_retirements"`
	ResumeRetirementsOpen   int `json:"resume_retirements_incomplete"`
	ResumeDisposals         int `json:"resume_disposals"`
	ResumeDisposalsOpen     int `json:"resume_disposals_incomplete"`
	OrdinaryResumeDisposals int `json:"ordinary_resume_disposals"`
	TransitionAttempts      int `json:"transition_attempts"`
	TransitionAttemptsOpen  int `json:"transition_attempts_incomplete"`
	LifecycleCollection     int `json:"lifecycle_collection"`
	LifecycleCleanup        int `json:"lifecycle_cleanup"`
	LifecycleOther          int `json:"lifecycle_other"`
	LifecycleOpen           int `json:"lifecycle_incomplete"`
	OwnerObservationsOpen   int `json:"owner_observations_incomplete"`
	GrantsUnexpired         int `json:"execution_grants_unexpired"`
	Preparations            int `json:"preparations"`
	PreparationsUnexpired   int `json:"preparations_unexpired"`
	// G18 (migration 0068): checkpoint_transition_cancellations rows and
	// machine incarnations marked transition_canceled_at. r4 tears down no
	// installation that holds either (escalation).
	TransitionCancellations int `json:"transition_cancellations"`
	IncarnationsCanceled    int `json:"incarnations_transition_canceled"`
}

// transitionQuery reads TransitionState. It issues no write.
const transitionQuery = `SELECT json_build_object(
 'checkpoints', (SELECT count(*) FROM machine_checkpoints),
 'checkpoints_not_retired', (SELECT count(*) FROM machine_checkpoints WHERE state<>'retired'),
 'resume_attempts', (SELECT count(*) FROM checkpoint_resume_attempts),
 'resume_retirements', (SELECT count(*) FROM checkpoint_resume_retirements),
 'resume_retirements_incomplete', (SELECT count(*) FROM checkpoint_resume_retirements WHERE completed_at IS NULL),
 'resume_disposals', (SELECT count(*) FROM checkpoint_resume_disposals),
 'resume_disposals_incomplete', (SELECT count(*) FROM checkpoint_resume_disposals WHERE completed_at IS NULL),
 'ordinary_resume_disposals', (SELECT count(*) FROM checkpoint_ordinary_resume_disposals),
 'transition_attempts', (SELECT count(*) FROM checkpoint_transition_attempts),
 'transition_attempts_incomplete', (SELECT count(*) FROM checkpoint_transition_attempts WHERE completed_at IS NULL),
 'lifecycle_collection', (SELECT count(*) FROM checkpoint_transition_lifecycle WHERE kind='collection'),
 'lifecycle_cleanup', (SELECT count(*) FROM checkpoint_transition_lifecycle WHERE kind='cleanup'),
 'lifecycle_other', (SELECT count(*) FROM checkpoint_transition_lifecycle WHERE kind NOT IN ('collection','cleanup')),
 'lifecycle_incomplete', (SELECT count(*) FROM checkpoint_transition_lifecycle WHERE completed_at IS NULL),
 'owner_observations_incomplete', (SELECT count(*) FROM checkpoint_transition_owner_observations WHERE completed_at IS NULL),
 'execution_grants_unexpired', (SELECT count(*) FROM checkpoint_transition_execution_grants WHERE expires_at>clock_timestamp()),
 'preparations', (SELECT count(*) FROM checkpoint_transition_preparations),
 'preparations_unexpired', (SELECT count(*) FROM checkpoint_transition_preparations WHERE expires_at>clock_timestamp()),
 'transition_cancellations', (SELECT count(*) FROM checkpoint_transition_cancellations),
 'incarnations_transition_canceled', (SELECT count(*) FROM machine_incarnations WHERE transition_canceled_at IS NOT NULL)
)`

// transitionCanceled refuses a database that records a G18 cancellation. A
// canceled attempt keeps completed_at NULL for ever (0068 refuses a result),
// and the runbook runs no second chain after an admission, so a cancellation
// leaves a lineage r4 does not bind: teardown after it is its own reviewed
// decision (docs/runbooks/m5-rev-s-review.md R3).
func transitionCanceled(t TransitionState) error {
	if t.TransitionCancellations != 0 || t.IncarnationsCanceled != 0 {
		return fmt.Errorf("refusing: the database records a G18 transition cancellation (%d cancellation(s), %d canceled incarnation(s)); teardown after checkpoint-transition-cancel is outside r4: stop and escalate (runbook M.0, stop table row admitted_not_launched), do not give M5-H6(h)", t.TransitionCancellations, t.IncarnationsCanceled)
	}
	return nil
}

// transitionSettled is M.0's "every row complete", checked on the snapshot
// itself so that no pin can admit an open row: an incomplete transition
// attempt, lifecycle row, owner observation, resume retirement or disposal,
// an unexpired grant or preparation, or a checkpoint that is not retired.
func transitionSettled(t TransitionState) error {
	open := []struct {
		name string
		n    int
	}{{"transition_attempts_incomplete", t.TransitionAttemptsOpen}, {"lifecycle_incomplete", t.LifecycleOpen},
		{"owner_observations_incomplete", t.OwnerObservationsOpen}, {"resume_retirements_incomplete", t.ResumeRetirementsOpen},
		{"resume_disposals_incomplete", t.ResumeDisposalsOpen}, {"execution_grants_unexpired", t.GrantsUnexpired},
		{"preparations_unexpired", t.PreparationsUnexpired}, {"checkpoints_not_retired", t.CheckpointsNotRetired}}
	for _, o := range open {
		if o.n != 0 {
			return fmt.Errorf("refusing: the transition lifecycle is not settled: %s=%d", o.name, o.n)
		}
	}
	return nil
}

const transitionSQL = "BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;\n" + transitionQuery + ";\nCOMMIT;\n"

// LabMount is one /proc/self/mountinfo entry at the lab mount point.
type LabMount struct {
	MountID      string   `json:"mount_id"`
	Device       string   `json:"device"`
	Source       string   `json:"source"`
	FSType       string   `json:"fstype"`
	Options      []string `json:"options"`
	SuperOptions []string `json:"super_options"`
}

// LabFSState is one observation of the lab filesystem stack.
type LabFSState struct {
	// Mounts at the lab mount point, and every mount strictly below it.
	Mounts []LabMount `json:"mounts"`
	Nested []string   `json:"nested"`
	// LoopBacking is the recorded loop device's sysfs backing_file ("" when
	// the device has none: detached or never attached).
	LoopBacking string `json:"loop_backing"`
	LoopDiscard string `json:"loop_discard_max_bytes"`
	// LoopReadOnly is that device's sysfs ro ("1": attached read-only).
	LoopReadOnly string `json:"loop_read_only"`
	// LoopsForImage is `losetup -j <image>`: every loop device backed by it.
	LoopsForImage []string `json:"loops_for_image"`
	// DataFree is statfs(DataRoot) f_bavail*f_frsize; DataMount the data
	// XFS mount (one rw xfs mount of the shared source at DataRoot).
	DataFree   uint64   `json:"data_free_bytes"`
	DataMount  LabMount `json:"data_mount"`
	DataMounts int      `json:"data_mounts"`
	// ProjectRows are the quota report rows naming G4Project (only read
	// while the lab filesystem is mounted).
	ProjectRows []string `json:"project_rows"`
	// Persistent are fstab lines or mount units naming the image or the
	// lab mount point (G3 writes none).
	Persistent []string `json:"persistent"`
}

// LabLog is xfs_logprint's summary of an XFS log: the tail and head block
// numbers, the state (CLEAN with an unmount record, DIRTY without), and the
// items of the transactions between the tail and the head: superblock
// buffers (log covering and freeze records) and every other kind.
type LabLog struct {
	Tail            string `json:"tail"`
	Head            string `json:"head"`
	State           string `json:"state"`
	Transactions    int    `json:"transactions"`
	SuperblockItems int    `json:"superblock_items"`
	OtherItems      int    `json:"other_items"`
	FirstOther      string `json:"first_other_item,omitempty"`
}

// UnitDetail is the exit record of a unit (systemctl show).
type UnitDetail struct {
	Result         string `json:"result"`
	NRestarts      int    `json:"n_restarts"`
	ExecMainCode   int    `json:"exec_main_code"`
	ExecMainStatus int    `json:"exec_main_status"`
	// ExecMainPID and ExecMainStartMonotonic (ExecMainStartTimestampMonotonic)
	// are 0 when systemd holds no exec status for the unit (it was collected
	// and reloaded, or never started this boot).
	ExecMainPID            int    `json:"exec_main_pid"`
	ExecMainStartMonotonic uint64 `json:"exec_main_start_monotonic"`
}

// M5Host is what r4 observes or does beyond Host. Every action is bound to
// the selected installation's fixed lab mount point and loop device.
type M5Host interface {
	LabFS(context.Context) (LabFSState, error)
	// UnmountLab runs umount (never lazy, never forced) of the lab mount.
	UnmountLab(context.Context) error
	// DetachLoop runs losetup -d of the recorded loop device.
	DetachLoop(context.Context) error
	UnitDetail(ctx context.Context, unit string) (UnitDetail, error)
	TransitionState(context.Context) (TransitionState, error)
	// AbandonState reads the abandon mode's open rows (abandonQuery).
	AbandonState(context.Context) (AbandonCP, error)
	// DeadNodeState reads the reserved node's row and issued certificates
	// (deadNodeQuery, read-only).
	DeadNodeState(context.Context) (DeadNodeEvidence, error)
	// WorkspaceDrainedExcept runs the workspace drain verifier without the
	// exact fleet entries named (serviceinstall, read-only); held, when not
	// empty, is the one active pool allocation it may see (the w3pp-e4 live
	// VMM's).
	WorkspaceDrainedExcept(ctx context.Context, skip []string, held string) error
	// ForwardingPreparedExceptHeld is ForwardingPrepared while the one pool
	// allocation held is still live (the w3pp-e4 live VMM's, at plan and 00):
	// it proves the host's pool network objects are exactly that
	// allocation's as the product created them, and compares the forwarding
	// state with the boot's record without exactly its host link
	// (serviceinstall.VerifyIPv4ForwardingPreparedExceptHeld, read-only).
	ForwardingPreparedExceptHeld(ctx context.Context, held string) (HeldNetwork, error)

	// The post-reset shape (w3pp-e4-cold, m5_cold.go).
	// AttachLabReadOnly runs losetup --find --show --read-only of the lab
	// image and returns the device.
	AttachLabReadOnly(context.Context) (string, error)
	// MountLabReadOnly mounts that device at the lab mount point with
	// coldMountOptions (read-only, no log recovery).
	MountLabReadOnly(ctx context.Context, device string) error
	// LabLog reads the XFS log's summary on that device (xfs_logprint -t,
	// which only reads).
	LabLog(ctx context.Context, device string) (LabLog, error)
	// ForwardingNotPreparedAfterReboot is the post-reboot forwarding check
	// (serviceinstall.VerifyIPv4ForwardingNotPreparedAfterReboot against the
	// installation's BootID, read-only); it returns the live snapshot. On the
	// accept-loss route, whose forwarding journal is in the unmounted image,
	// it is serviceinstall.VerifyIPv4ForwardingNotPreparedAfterRebootFromPlan
	// over the reviewed service plan's recorded pre-preparation state.
	ForwardingNotPreparedAfterReboot(context.Context) (json.RawMessage, error)
	// RuntimeDrainedExcept is RuntimeDrained over the workspace without the
	// exact fleet entries named and with the one recorded pool claim held
	// (serviceinstall.VerifyForwardingRuntimeDrainedExceptHeld, read-only).
	RuntimeDrainedExcept(ctx context.Context, skip []string, held string) error
	// The transitioning shape (w5ppp-i5, m5_abandon_staged.go).
	// WorkspaceDrainedExceptStaged is WorkspaceDrainedExcept whose pool may
	// hold exactly the one staged, never-activated allocation staged
	// (serviceinstall.VerifyForwardingWorkspaceDrainedExceptStaged,
	// read-only).
	WorkspaceDrainedExceptStaged(ctx context.Context, skip []string, staged string) error
	// ForwardingPreparedExceptStaged proves the staged allocation is exactly
	// the product's closed stage and compares the forwarding state with the
	// boot's record without its host end
	// (serviceinstall.VerifyIPv4ForwardingPreparedExceptStaged, read-only).
	ForwardingPreparedExceptStaged(ctx context.Context, staged string) (StagedNetwork, error)
	// ReleaseStagedNetwork releases exactly that planned allocation with the
	// product's Close and deletes its namespace
	// (serviceinstall.ReleaseAbandonedStagedNetwork). 02n only.
	ReleaseStagedNetwork(ctx context.Context, staged string, want StagedNetwork) error
	// RuntimeCgroup observes one cgroup v2 directory below the helper's unit
	// cgroup (exists, inode, process count, child directories; read-only).
	RuntimeCgroup(ctx context.Context, path string) (CgroupState, error)

	// RuntimeResidueAbsent is the runtime half of the drain verifier alone:
	// no process in the runtime cgroups and no owned network namespace
	// (serviceinstall.VerifyForwardingRuntimeResidueAbsent, read-only). The
	// accept-loss route runs it at plan and 03: the workspace is in the lab
	// image, which it never mounts.
	RuntimeResidueAbsent(context.Context) error
}

// HeldNetwork is the held allocation's host network the forwarding check
// exempted (hostruntime.HeldPersistentNetwork), bound in the manifest.
type HeldNetwork struct {
	ID                    string `json:"id"`
	Namespace             string `json:"namespace"`
	Slot                  int    `json:"slot"`
	HostLink              string `json:"host_link"`
	HostIfIndex           int    `json:"host_ifindex"`
	HostAddress           string `json:"host_address"`
	HostTable             string `json:"host_table"`
	HostPolicySHA256      string `json:"host_policy_sha256"`
	NamespacePolicySHA256 string `json:"namespace_policy_sha256"`
	GuestRoute            string `json:"guest_route"`
}

func (e *Env) m5Host() (M5Host, error) {
	h, ok := e.Host.(M5Host)
	if !ok {
		return nil, errors.New("host adapter has no M5 lab filesystem support")
	}
	return h, nil
}
