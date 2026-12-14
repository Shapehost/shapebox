package soak

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/userclient"
)

// MachineState is the harness view of one machine.
type MachineState struct {
	ID       string
	Observed string
	Desired  string
}

// API is the subset of the user API the workload drives. Every call is one
// bounded HTTP request; waiting is done by the runner via polling.
type API interface {
	// Create admits a machine from the configured template.
	Create(ctx context.Context) (machine, operation string, err error)
	// Act runs start, stop, delete, suspend or resume on a machine.
	Act(ctx context.Context, action, machine string) (operation string, err error)
	// CreateSnapshot captures a stopped machine.
	CreateSnapshot(ctx context.Context, machine string) (snapshot, operation string, err error)
	// DeleteSnapshot deletes a snapshot.
	DeleteSnapshot(ctx context.Context, snapshot string) (operation string, err error)
	// RestoreSnapshot admits a new machine from a ready snapshot.
	RestoreSnapshot(ctx context.Context, snapshot string) (machine, operation string, err error)
	// RestorePublication forks the selected test publication.
	RestorePublication(ctx context.Context, seed PublicationSeed) (machine, operation string, err error)
	// SnapshotState returns the snapshot's state.
	SnapshotState(ctx context.Context, snapshot string) (string, error)
	// Machines lists the project's machines.
	Machines(ctx context.Context) (map[string]MachineState, error)
	// Exec runs argv in a running machine and returns once it completes.
	Exec(ctx context.Context, machine string, argv []string, timeout time.Duration) (exitCode int, err error)
}

// errorCategory reduces API errors to bounded, non-secret categories.
func errorCategory(err error) string {
	if err == nil {
		return ""
	}
	var api *userclient.APIError
	if errors.As(err, &api) {
		return "api_" + api.Code
	}
	var stream streamFailure
	if errors.As(err, &stream) {
		return "stream_" + string(stream)
	}
	var lost *StateLossError
	if errors.As(err, &lost) {
		return "state_" + string(lost.Kind)
	}
	switch {
	case errors.Is(err, errPublicationUnconfirmed):
		return "publication_unconfirmed"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, errPublicationSeed):
		return "publication_seed"
	case errors.Is(err, errPublicationMarker):
		return "publication_marker"
	case errors.Is(err, errBadState):
		return "bad_state"
	case errors.Is(err, errExecFailed):
		return "exec_nonzero"
	case errors.Is(err, errCanaryUnsupported):
		return "canary_unsupported"
	}
	return "transport"
}

var (
	errBeforeMutation = errors.New("client rotation failed before submission")
	errBadState       = errors.New("machine entered a non-recoverable state")
	errExecFailed     = errors.New("exec returned non-zero")
)

// UserAPI implements API with internal/userclient. Calls are serialized
// because userclient keeps private single-writer state; requests are short,
// so serialization bounds request rate rather than workload concurrency.
// Request history is bounded per state directory, so the client rotates to a
// fresh subdirectory (and logs in again) before reaching the limit.
type UserAPI struct {
	cfg      Config
	password string
	runID    string

	mu       sync.Mutex
	client   *userclient.Client
	requests int
	rotation int
	seq      int
	// pins counts the stream sessions using each client. A rotation keeps a
	// pinned client open (retired) until its last session ends: desktops,
	// terminals and file transfers are bound to the login that created them.
	pins    map[*userclient.Client]int
	retired map[*userclient.Client]bool
}

// requestsPerState stays below userclient's per-directory request history
// limit (1024), leaving room for exec identity files.
const requestsPerState = 400

// NewUserAPI logs in using the protected password file.
func NewUserAPI(ctx context.Context, cfg Config, runID string) (*UserAPI, error) {
	info, err := os.Lstat(cfg.PasswordFile)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("password_file must be a regular file readable only by its owner")
	}
	b, err := os.ReadFile(cfg.PasswordFile)
	if err != nil || len(b) > 4096 {
		return nil, errors.New("cannot read password_file")
	}
	a := &UserAPI{cfg: cfg, password: strings.TrimRight(string(b), "\r\n"), runID: runID}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a, a.rotateLocked(ctx)
}

func (a *UserAPI) rotateLocked(ctx context.Context) error {
	a.rotation++
	dir := filepath.Join(a.cfg.StateDirectory, fmt.Sprintf("%s-%04d", a.runID, a.rotation))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return errors.New("cannot create client state directory")
	}
	c, err := userclient.Open(userclient.Config{Origin: a.cfg.Origin, StateDirectory: dir, CAFile: a.cfg.CAFile, DevLoopback: a.cfg.DevLoopback})
	if err != nil {
		return err
	}
	if err = c.Login(ctx, a.cfg.Email, a.password); err != nil {
		c.Close()
		return err
	}
	// Keep the current client and request budget until replacement succeeds.
	// A failed rotation must not leave the next inventory poll without a client.
	if a.client != nil {
		if a.pins[a.client] > 0 {
			if a.retired == nil {
				a.retired = map[*userclient.Client]bool{}
			}
			a.retired[a.client] = true
		} else {
			a.client.Close()
		}
	}
	a.client, a.requests = c, 0
	return nil
}

// Close releases the client.
func (a *UserAPI) Close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.client != nil {
		a.client.Close()
		a.client = nil
	}
	for c := range a.retired {
		c.Close()
	}
	a.retired = nil
}

// mutate runs one named request, rotating state when the budget is used.
func (a *UserAPI) mutate(ctx context.Context, fn func(c *userclient.Client, name string) (json.RawMessage, error)) (json.RawMessage, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.requests >= requestsPerState {
		if err := a.rotateLocked(ctx); err != nil {
			return nil, errors.Join(errBeforeMutation, err)
		}
	}
	a.requests++
	a.seq++
	name := fmt.Sprintf("soak-%s-%d", a.runID, a.seq)
	data, err := fn(a.client, name)
	if err != nil && err.Error() == "login required" {
		if rerr := a.rotateLocked(ctx); rerr != nil {
			return nil, errors.Join(errBeforeMutation, rerr)
		}
		a.requests++
		data, err = fn(a.client, name+"-r")
	}
	return data, err
}

func (a *UserAPI) read(ctx context.Context, fn func(c *userclient.Client) (json.RawMessage, error)) (json.RawMessage, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	data, err := fn(a.client)
	if err != nil && strings.Contains(err.Error(), "login required") {
		if rerr := a.rotateLocked(ctx); rerr != nil {
			return nil, rerr
		}
		data, err = fn(a.client)
	}
	return data, err
}

func (a *UserAPI) Create(ctx context.Context) (string, string, error) {
	data, err := a.mutate(ctx, func(c *userclient.Client, name string) (json.RawMessage, error) {
		return c.Mutate(ctx, name, a.cfg.Project, "create", a.cfg.Template)
	})
	if err != nil {
		return "", "", err
	}
	var r struct {
		Machine machines.Machine `json:"machine"`
	}
	if json.Unmarshal(data, &r) != nil || r.Machine.ID == "" {
		return "", "", errors.New("invalid create response")
	}
	return r.Machine.ID, firstNonEmpty(r.Machine.CurrentOperationID, r.Machine.OperationID), nil
}

func (a *UserAPI) Act(ctx context.Context, action, machine string) (string, error) {
	switch action {
	case "start", "stop", "delete", "suspend", "resume":
	default:
		return "", errors.New("unsupported action")
	}
	data, err := a.mutate(ctx, func(c *userclient.Client, name string) (json.RawMessage, error) {
		return c.Mutate(ctx, name, a.cfg.Project, action, machine)
	})
	if err != nil {
		return "", err
	}
	return actionOperation(action, data)
}

// Decode only the operation handles used for correlation. A resume reply
// also carries the original suspend operation in its discovery record.
func actionOperation(action string, data json.RawMessage) (string, error) {
	type handle struct {
		Operation string `json:"operation_id"`
	}
	var r struct {
		Machine struct {
			Current string `json:"current_operation_id"`
		} `json:"machine"`
		Stop       handle `json:"stop"`
		Deletion   handle `json:"deletion"`
		Operation  handle `json:"operation"`
		Checkpoint struct {
			Discovery struct {
				Source struct {
					Suspend string `json:"suspend_operation_id"`
				} `json:"source"`
			} `json:"discovery"`
			Resume handle `json:"resume_command"`
		} `json:"checkpoint"`
	}
	if json.Unmarshal(data, &r) != nil {
		return "", errors.New("invalid action response")
	}
	var id string
	switch action {
	case "start":
		id = r.Machine.Current
	case "stop":
		id = r.Stop.Operation
	case "delete":
		id = r.Deletion.Operation
	case "suspend":
		id = r.Checkpoint.Discovery.Source.Suspend
	case "resume":
		id = r.Checkpoint.Resume.Operation
	case "snapshot-delete":
		id = r.Operation.Operation
	}
	if id == "" {
		return "", errors.New("missing action operation")
	}
	return id, nil
}

func (a *UserAPI) CreateSnapshot(ctx context.Context, machine string) (string, string, error) {
	data, err := a.mutate(ctx, func(c *userclient.Client, name string) (json.RawMessage, error) {
		return c.Mutate(ctx, name, a.cfg.Project, "snapshot-create", machine)
	})
	if err != nil {
		return "", "", err
	}
	var r struct {
		Snapshot machines.Snapshot `json:"snapshot"`
	}
	if json.Unmarshal(data, &r) != nil || r.Snapshot.ID == "" {
		return "", "", errors.New("invalid snapshot response")
	}
	return r.Snapshot.ID, r.Snapshot.CreateOperationID, nil
}

func (a *UserAPI) DeleteSnapshot(ctx context.Context, snapshot string) (string, error) {
	data, err := a.mutate(ctx, func(c *userclient.Client, name string) (json.RawMessage, error) {
		return c.Mutate(ctx, name, a.cfg.Project, "snapshot-delete", snapshot)
	})
	if err != nil {
		return "", err
	}
	return actionOperation("snapshot-delete", data)
}

func (a *UserAPI) RestoreSnapshot(ctx context.Context, snapshot string) (string, string, error) {
	data, err := a.mutate(ctx, func(c *userclient.Client, name string) (json.RawMessage, error) {
		return c.Mutate(ctx, name, a.cfg.Project, "snapshot-restore", snapshot)
	})
	if err != nil {
		return "", "", err
	}
	return decodeRestore(data)
}

// decodeRestore reads the restore admission {"machine": Machine, ...}.
func decodeRestore(data json.RawMessage) (string, string, error) {
	var r struct {
		Machine *machines.Machine `json:"machine"`
	}
	if json.Unmarshal(data, &r) != nil || r.Machine == nil || r.Machine.ID == "" {
		return "", "", errors.New("invalid restore response")
	}
	return r.Machine.ID, firstNonEmpty(r.Machine.CurrentOperationID, r.Machine.OperationID), nil
}

func (a *UserAPI) SnapshotState(ctx context.Context, snapshot string) (string, error) {
	data, err := a.read(ctx, func(c *userclient.Client) (json.RawMessage, error) {
		return c.Get(ctx, a.cfg.Project, "snapshot", snapshot)
	})
	if err != nil {
		return "", err
	}
	var r struct {
		State    string `json:"state"`
		Snapshot *struct {
			State string `json:"state"`
		} `json:"snapshot"`
	}
	if json.Unmarshal(data, &r) != nil {
		return "", errors.New("invalid snapshot response")
	}
	if r.Snapshot != nil {
		return r.Snapshot.State, nil
	}
	return r.State, nil
}

func (a *UserAPI) Machines(ctx context.Context) (map[string]MachineState, error) {
	data, err := a.read(ctx, func(c *userclient.Client) (json.RawMessage, error) {
		return c.Get(ctx, a.cfg.Project, "machines", "")
	})
	if err != nil {
		return nil, err
	}
	var r struct {
		Machines []machines.Machine `json:"machines"`
	}
	if json.Unmarshal(data, &r) != nil {
		return nil, errors.New("invalid machines response")
	}
	out := make(map[string]MachineState, len(r.Machines))
	for _, m := range r.Machines {
		out[m.ID] = MachineState{ID: m.ID, Observed: m.ObservedState, Desired: m.DesiredState}
	}
	return out, nil
}

func (a *UserAPI) Exec(ctx context.Context, machine string, argv []string, timeout time.Duration) (int, error) {
	input := userclient.ExecInput{Argv: argv, Env: []string{}, Cwd: "/", TimeoutMS: int(timeout / time.Millisecond), MaxOutputBytes: 4096}
	data, err := a.mutate(ctx, func(c *userclient.Client, name string) (json.RawMessage, error) {
		return c.Exec(ctx, name, a.cfg.Project, machine, input)
	})
	if err != nil {
		return -1, err
	}
	rec, err := decodeExecAdmission(data)
	if err != nil {
		return -1, err
	}
	for rec.Status == "pending" {
		select {
		case <-ctx.Done():
			return -1, ctx.Err()
		case <-time.After(a.cfg.PollInterval.Duration):
		}
		data, err = a.read(ctx, func(c *userclient.Client) (json.RawMessage, error) {
			return c.ExecResult(ctx, a.cfg.Project, machine, rec.ID)
		})
		if err != nil {
			return -1, err
		}
		if json.Unmarshal(data, &rec) != nil {
			return -1, errors.New("invalid exec result")
		}
	}
	if rec.Status != "completed" || rec.Result == nil || rec.Result.ExitCode == nil {
		return -1, errExecFailed
	}
	return *rec.Result.ExitCode, nil
}

// decodeExecAdmission reads the 202 admission envelope
// {"exec": record, "replayed": bool}; result polls return the bare record.
func decodeExecAdmission(data json.RawMessage) (machines.ExecRecord, error) {
	var env struct {
		Exec *machines.ExecRecord `json:"exec"`
	}
	if json.Unmarshal(data, &env) != nil || env.Exec == nil || env.Exec.ID == "" {
		return machines.ExecRecord{}, errors.New("invalid exec response")
	}
	return *env.Exec, nil
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}
