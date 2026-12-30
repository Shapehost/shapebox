// Package androidacceptance drives the managed Android acceptance sequence
// (M6-01 cold readiness, M6-02 device operations, M6-03 fork disclosure,
// M6-05 ADB exposure and M0-10 lifecycle cycles) against an installed control
// plane and one enrolled Android-capable node.
//
// The driver never retries a mutation. Every mutation uses a fresh, run-scoped
// request name; reads are polled only until their deadline. Every assertion is
// recorded, and a failed assertion fails the run. Dependent steps are skipped
// and recorded as skipped rather than attempted against unknown state.
package androidacceptance

import (
	"context"
	"time"

	"github.com/shapehost/shapebox/internal/androidops"
	"github.com/shapehost/shapebox/internal/androidruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/userclient"
)

// ProbePackage is the pinned ordinary-launcher probe (fixtures/android-api-probe).
const ProbePackage = "com.agentscloud.apiprobe"

// MachineRef carries the identities the node observer needs to locate the
// owned runtime records of a machine; it never carries credentials.
type MachineRef struct {
	ID                 string `json:"id"`
	OperationID        string `json:"operation_id"`
	CurrentOperationID string `json:"current_operation_id"`
}

func refOf(m machines.Machine) MachineRef {
	return MachineRef{ID: m.ID, OperationID: m.OperationID, CurrentOperationID: m.CurrentOperationID}
}

// AndroidRequest is one bounded typed Android action.
type AndroidRequest struct {
	Action       string
	Binding      *androidops.Binding
	TransferID   string
	Upload       *androidops.Upload
	Package      string
	Text         string
	Orientation  string
	DisplayEpoch string

	// ExpectedStartOperationID comes from the verified machine inventory.
	// Keep it local, separate from the Android action sent to the server.
	ExpectedStartOperationID string `json:"-"`
}

// AndroidOutcome is the terminal state of one typed Android operation. Result
// is set only for a completed operation whose typed result validated against
// the exact request and operation identity. Refused requires the guest's
// explicit no-editor or stale-epoch outcome on the admitted command.
// Admission errors and unconfirmed operations never count as refusals.
type AndroidOutcome struct {
	OperationID string
	Status      string
	Result      *androidops.Result
	Refused     bool
	Detail      string
}

// Upload is a committed file-stream upload ready for typed install.
type Upload struct {
	TransferID string
	Upload     androidops.Upload
}

// RestoreOperation is the project operation view, read separately from
// the restore admission. Only a local machine.restore targets a snapshot.
type RestoreOperation struct {
	ID, ProjectID, Action string
	DesiredState          struct {
		Target string `json:"target"`
	}
}

// ForkResult pairs the admission with its independent operation read.
type ForkResult struct {
	Operation  RestoreOperation
	Machine    machines.Machine
	Disclosure *androidruntime.ForkDisclosure
}

// API is the browser-facing control-plane surface used by the driver. One
// implementation is bound to one project and one authenticated session.
type API interface {
	Templates(ctx context.Context) ([]machines.Template, error)
	CreateMachine(ctx context.Context, name, templateID string) (machines.Machine, error)
	Machine(ctx context.Context, id string) (machines.Machine, error)
	StartMachine(ctx context.Context, name, machine string) (machines.Machine, error)
	StopMachine(ctx context.Context, name, machine string) (machines.StopRequest, error)
	DeleteMachine(ctx context.Context, name, machine string) error
	// CheckpointAction admits suspend, resume or checkpoint-delete.
	CheckpointAction(ctx context.Context, name, action, machine string) (machines.CheckpointOperation, error)
	Checkpoint(ctx context.Context, id string) (machines.CheckpointOperation, error)
	Collect(ctx context.Context, name, checkpoint string) (machines.CheckpointOperation, error)
	CreateSnapshot(ctx context.Context, name, machine string) (machines.Snapshot, error)
	Snapshot(ctx context.Context, id string) (machines.Snapshot, error)
	RestoreSnapshot(ctx context.Context, name, snapshot string) (ForkResult, error)
	DeleteSnapshot(ctx context.Context, name, snapshot string) error
	Android(ctx context.Context, machine string, q AndroidRequest) (AndroidOutcome, error)
	// UploadAPK streams apk to the new guest workspace file named file.
	UploadAPK(ctx context.Context, name, machine, file string, apk []byte, sha256 string) (Upload, error)
	OpenViewer(ctx context.Context, machine, orientation string) (Viewer, error)
	// RawAccess attempts to create a generic guest exec, file, terminal or
	// preview session and returns the server's typed rejection.
	RawAccess(ctx context.Context, machine, kind string) (*userclient.APIError, error)
}

// ForeignProbe uses a separate identity that is not a member of the run's
// project and returns the rejection of a read and a typed Android action on
// the run's machine.
type ForeignProbe interface {
	Probe(ctx context.Context, project, machine string) (read, action *userclient.APIError, err error)
}

// Viewer is one gateway-enforced native Android desktop attachment.
type Viewer interface {
	Frame(ctx context.Context) (*Frame, error)
	Tap(ctx context.Context, x, y int) error
	Swipe(ctx context.Context, x1, y1, x2, y2 int) error
	Close() error
}

// Observer is the read-only node-side observer (scripts/lab/android_acceptance_observer.py).
type Observer interface {
	Readiness(ctx context.Context, m MachineRef) (Readiness, error)
	Exposure(ctx context.Context, m MachineRef) (Exposure, error)
	Clock(ctx context.Context, m MachineRef) (ClockSample, error)
	Identity(ctx context.Context, m MachineRef) (Identity, error)
	Privilege(ctx context.Context, m MachineRef) (Privilege, error)
	Leaks(ctx context.Context, operations []string) (Leaks, error)
	// CPU samples the runtime's node helper cgroup CPU usage (M6-04 profile).
	CPU(ctx context.Context, m MachineRef) (CPUSample, error)
}

// PortProber attempts a TCP connection from the driver's vantage point.
type PortProber interface {
	Dial(ctx context.Context, address string) error
}

// Config is the reviewed run configuration. Durations of zero select defaults.
type Config struct {
	Project              string
	TemplateID           string
	ExpectedTargetSHA256 string // From the pinned qualification comparison. Empty for development runs.
	APK                  []byte
	APKSHA256            string
	Cycles               int
	ReadinessTimeout     time.Duration
	LifecycleTimeout     time.Duration
	CheckpointTimeout    time.Duration
	UITimeout            time.Duration
	PollInterval         time.Duration
	SuspendDwell         time.Duration
	ClockTolerance       time.Duration
	ExternalADBTargets   []string
	PreviewDisabled      bool
	EvidenceDirectory    string
	KeepOnFailure        bool
	// M604, when set, adds the M6-04 app set, graphics profile and
	// concurrent viewer steps.
	M604 *M604
}

func (c *Config) defaults() {
	if c.Cycles == 0 {
		c.Cycles = 2
	}
	set := func(d *time.Duration, v time.Duration) {
		if *d == 0 {
			*d = v
		}
	}
	set(&c.ReadinessTimeout, 20*time.Minute)
	set(&c.LifecycleTimeout, 10*time.Minute)
	set(&c.CheckpointTimeout, 5*time.Minute)
	set(&c.UITimeout, 30*time.Second)
	set(&c.PollInterval, 2*time.Second)
	set(&c.SuspendDwell, 5*time.Second)
	set(&c.ClockTolerance, 5*time.Second)
}
