package androidacceptance

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/shapehost/shapebox/internal/androidops"
	"github.com/shapehost/shapebox/internal/androidruntime"
	"github.com/shapehost/shapebox/internal/guestfile"
	"github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/userclient"
)

// ClientAPI implements API over the authenticated browser-facing client. Each
// mutation goes through userclient's durable request records, so a request
// name is bound to one exact input and is never silently resent.
type ClientAPI struct {
	C                  *userclient.Client
	Project            string
	RequireFreshLaunch bool
	// ActionTimeout bounds waiting for one typed Android operation.
	ActionTimeout time.Duration
	Poll          time.Duration
}

func randomKey() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func decodeInto(raw json.RawMessage, e error, v any) error {
	if e != nil {
		return e
	}
	if json.Unmarshal(raw, v) != nil {
		return errors.New("invalid API response")
	}
	return nil
}

func (a ClientAPI) Templates(ctx context.Context) ([]machines.Template, error) {
	var out struct {
		Templates []machines.Template `json:"templates"`
	}
	raw, e := a.C.Get(ctx, a.Project, "templates", "")
	return out.Templates, decodeInto(raw, e, &out)
}

func (a ClientAPI) CreateMachine(ctx context.Context, name, template string) (machines.Machine, error) {
	return a.admitMachine(ctx, name, "create", template)
}

func (a ClientAPI) StartMachine(ctx context.Context, name, machine string) (machines.Machine, error) {
	return a.admitMachine(ctx, name, "start", machine)
}

// Only release-bound launches require a fresh qualification decision.
// Leave stop, delete and checkpoint cleanup on the normal recovery path.
func (a ClientAPI) launch(ctx context.Context, name, action, target string) (json.RawMessage, error) {
	if a.RequireFreshLaunch {
		return a.C.FreshLaunch(ctx, name, a.Project, action, target)
	}
	return a.C.Mutate(ctx, name, a.Project, action, target)
}

func (a ClientAPI) admitMachine(ctx context.Context, name, action, target string) (machines.Machine, error) {
	var out struct {
		Machine machines.Machine `json:"machine"`
	}
	raw, e := a.launch(ctx, name, action, target)
	if e = decodeInto(raw, e, &out); e == nil && out.Machine.ID == "" {
		e = errors.New("machine admission lacks identity")
	}
	return out.Machine, e
}

func (a ClientAPI) Machine(ctx context.Context, id string) (machines.Machine, error) {
	raw, err := a.C.Get(ctx, a.Project, "machines", "")
	if err != nil {
		return machines.Machine{}, err
	}
	return inventoryMachine(raw, id)
}

// A missing reservation field is not evidence that cleanup released it.
// Track presence separately from the Machine zero value.
type inventoryHold struct{ seen, held bool }

func (h *inventoryHold) UnmarshalJSON(raw []byte) error {
	if h.seen || (string(raw) != "true" && string(raw) != "false") {
		return errors.New("invalid checkpoint reservation flag")
	}
	h.seen, h.held = true, string(raw) == "true"
	return nil
}

func inventoryMachine(raw json.RawMessage, id string) (machines.Machine, error) {
	var out struct {
		Machines []struct {
			machines.Machine
			Hold inventoryHold `json:"checkpoint_held"`
		} `json:"machines"`
	}
	if err := decodeInto(raw, nil, &out); err != nil {
		return machines.Machine{}, err
	}
	var result machines.Machine
	found := false
	for _, row := range out.Machines {
		if row.ID != id {
			continue
		}
		if found || ((row.ObservedState == "deleted" || row.ObservedState == "stopped") && !row.Hold.seen) {
			return machines.Machine{}, errors.New("ambiguous or incomplete machine inventory")
		}
		result, found = row.Machine, true
		result.CheckpointHeld = row.Hold.held
	}
	if !found {
		return machines.Machine{}, errors.New("machine absent from project listing")
	}
	return result, nil
}

func (a ClientAPI) StopMachine(ctx context.Context, name, machine string) (machines.StopRequest, error) {
	var out struct {
		Stop machines.StopRequest `json:"stop"`
	}
	raw, e := a.C.Mutate(ctx, name, a.Project, "stop", machine)
	if e = decodeInto(raw, e, &out); e != nil {
		return machines.StopRequest{}, e
	}
	return out.Stop, nil
}

func (a ClientAPI) DeleteMachine(ctx context.Context, name, machine string) error {
	_, e := a.C.Mutate(ctx, name, a.Project, "delete", machine)
	return e
}

func (a ClientAPI) CheckpointAction(ctx context.Context, name, action, machine string) (machines.CheckpointOperation, error) {
	var out struct {
		Checkpoint machines.CheckpointOperation `json:"checkpoint"`
	}
	if action != "suspend" && action != "resume" && action != "checkpoint-delete" {
		return out.Checkpoint, errors.New("unsupported checkpoint action")
	}
	var raw json.RawMessage
	var e error
	if action == "resume" {
		raw, e = a.launch(ctx, name, action, machine)
	} else {
		raw, e = a.C.Mutate(ctx, name, a.Project, action, machine)
	}
	if e = decodeInto(raw, e, &out); e == nil && out.Checkpoint.ID == "" {
		e = errors.New("checkpoint response lacks identity")
	}
	return out.Checkpoint, e
}

func (a ClientAPI) Checkpoint(ctx context.Context, id string) (machines.CheckpointOperation, error) {
	var out machines.CheckpointOperation
	raw, e := a.C.Get(ctx, a.Project, "checkpoint", id)
	return out, decodeInto(raw, e, &out)
}

func (a ClientAPI) Collect(ctx context.Context, name, checkpoint string) (machines.CheckpointOperation, error) {
	var out struct {
		Checkpoint machines.CheckpointOperation `json:"checkpoint"`
	}
	raw, e := a.C.Mutate(ctx, name, a.Project, "checkpoint-collect", checkpoint)
	return out.Checkpoint, decodeInto(raw, e, &out)
}

func (a ClientAPI) CreateSnapshot(ctx context.Context, name, machine string) (machines.Snapshot, error) {
	var out struct {
		Snapshot machines.Snapshot `json:"snapshot"`
	}
	raw, e := a.C.Mutate(ctx, name, a.Project, "snapshot-create", machine)
	if e = decodeInto(raw, e, &out); e == nil && out.Snapshot.ID == "" {
		e = errors.New("snapshot response lacks identity")
	}
	return out.Snapshot, e
}

func (a ClientAPI) Snapshot(ctx context.Context, id string) (machines.Snapshot, error) {
	var out machines.Snapshot
	raw, e := a.C.Get(ctx, a.Project, "snapshot", id)
	return out, decodeInto(raw, e, &out)
}

func (a ClientAPI) RestoreSnapshot(ctx context.Context, name, snapshot string) (ForkResult, error) {
	var out struct {
		Machine    machines.Machine               `json:"machine"`
		Disclosure *androidruntime.ForkDisclosure `json:"fork_disclosure"`
	}
	raw, e := a.launch(ctx, name, "snapshot-restore", snapshot)
	if e = decodeInto(raw, e, &out); e == nil && out.Machine.ID == "" {
		e = errors.New("restore response lacks machine identity")
	}
	if e != nil {
		return ForkResult{}, e
	}
	f := ForkResult{Machine: out.Machine, Disclosure: out.Disclosure}
	raw, e = a.C.Get(ctx, a.Project, "operation", out.Machine.OperationID)
	if e = decodeInto(raw, e, &f.Operation); e != nil {
		return ForkResult{}, e
	}
	return f, nil
}

func (a ClientAPI) DeleteSnapshot(ctx context.Context, name, snapshot string) error {
	_, e := a.C.Mutate(ctx, name, a.Project, "snapshot-delete", snapshot)
	return e
}

// Android admits one action with a fresh key and polls its session-bound
// operation. A transport loss after admission is reported, never resubmitted.
func (a ClientAPI) Android(ctx context.Context, machine string, q AndroidRequest) (AndroidOutcome, error) {
	var o AndroidOutcome
	if !operationID.MatchString(q.ExpectedStartOperationID) {
		return o, errors.New("Android action requires the expected start operation ID")
	}
	in := userclient.AndroidActionInput{Key: randomKey(), Action: q.Action, Binding: q.Binding, TransferID: q.TransferID, Package: q.Package, Text: q.Text, Orientation: q.Orientation, DisplayEpoch: q.DisplayEpoch}
	raw, e := a.C.AndroidAction(ctx, a.Project, machine, in)
	var admitted struct {
		Operation machines.ExecRecord `json:"operation"`
	}
	if e = decodeInto(raw, e, &admitted); e != nil {
		var rejected *userclient.APIError
		if errors.As(e, &rejected) {
			o.Status, o.Detail = "rejected_at_admission", fmt.Sprintf("%d %s", rejected.Status, rejected.Code)
			// An admission error supplies no evidence from the guest.
			return o, nil
		}
		return o, e
	}
	op := admitted.Operation
	if !operationID.MatchString(op.ID) {
		o.Status, o.Detail = "invalid_result", "Android admission lacks an operation ID"
		return o, nil
	}
	o.OperationID = op.ID
	if op.ProjectID != a.Project || op.MachineID != machine || op.StartOperationID != q.ExpectedStartOperationID ||
		!evidenceDigest.MatchString(op.CommandSHA256) {
		o.Status, o.Detail = "invalid_result", "Android admission lacks the requested command binding"
		return o, nil
	}
	timeout, poll := a.ActionTimeout, a.Poll
	if timeout == 0 {
		timeout = 3 * time.Minute
	}
	if poll == 0 {
		poll = time.Second
	}
	// Keep every confirming read and poll delay inside the same budget.
	// Use the earlier parent deadline too, even if its timer has not fired.
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	end, _ := ctx.Deadline()
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !time.Now().Before(end) {
			return context.DeadlineExceeded
		}
		return nil
	}
	for {
		if err := check(); err != nil {
			return o, fmt.Errorf("Android operation %s: %w", o.OperationID, err)
		}
		raw, e = a.C.AndroidOperation(ctx, a.Project, machine, o.OperationID)
		var r machines.ExecRecord
		if e = decodeInto(raw, e, &r); e != nil {
			// The client intentionally masks transport errors on reads.
			if err := check(); err != nil {
				e = err
			}
			return o, fmt.Errorf("Android operation %s read failed: %w", o.OperationID, e)
		}
		// Even an intermediate poll must identify the same admitted command.
		if r.ID != op.ID || r.ProjectID != op.ProjectID || r.MachineID != op.MachineID ||
			r.StartOperationID != op.StartOperationID || r.CommandSHA256 != op.CommandSHA256 {
			o.Status, o.Detail = "invalid_result", "Android operation differs from admission"
			return o, nil
		}
		if r.Status != "pending" {
			// A late or canceled reply proves neither success nor refusal.
			terminal := o
			terminal.Status = r.Status
			terminal = a.outcome(terminal, r, machine, q)
			if err := check(); err != nil {
				return o, fmt.Errorf("Android operation %s: %w", o.OperationID, err)
			}
			return terminal, nil
		}
		o.Status = r.Status
		if e = pause(ctx, min(poll, time.Until(end))); e != nil {
			return o, fmt.Errorf("Android operation %s: %w", o.OperationID, e)
		}
	}
}

func (a ClientAPI) outcome(o AndroidOutcome, r machines.ExecRecord, machine string, q AndroidRequest) AndroidOutcome {
	x := r.Result
	// A mismatched record can prove neither a successful action nor a
	// definite rejection, even if its output looks like the expected result.
	if r.ID != o.OperationID || r.ProjectID != a.Project || r.MachineID != machine ||
		(x != nil && (x.ExecID != r.ID || x.Status != r.Status || x.CommandSHA256 != r.CommandSHA256)) {
		o.Status, o.Detail = "invalid_result", "Android operation or command binding differs"
		return o
	}
	request := androidops.Request{Version: 1, DeviceID: machine, Action: q.Action, Binding: q.Binding, Upload: q.Upload, Package: q.Package, Text: q.Text, Orientation: q.Orientation, DisplayEpoch: q.DisplayEpoch}
	if r.Status != "completed" || x == nil || x.ExitCode == nil || *x.ExitCode != 0 || x.TimedOut || x.Canceled || x.Truncated {
		if x != nil {
			code := -1
			if x.ExitCode != nil {
				code = *x.ExitCode
			}
			o.Detail = fmt.Sprintf("exit=%d timed_out=%t canceled=%t truncated=%t stderr=%q", code, x.TimedOut, x.Canceled, x.Truncated, string(bytes.TrimSpace(x.Stderr)))
			// The guest reserves a bare exit 1 for no editor and a stale display epoch.
			o.Refused = (q.Action == "text" || q.Action == "orientation") && request.Valid() && q.TransferID == "" &&
				operationID.MatchString(r.ID) && evidenceDigest.MatchString(r.CommandSHA256) && r.AndroidRefusal == nil &&
				r.Status == "completed" && x.Version == 1 && code == 1 && x.ErrorCode == "" &&
				!x.TimedOut && !x.Canceled && !x.Truncated && len(x.Stdout) == 0 && len(x.Stderr) == 0
		}
		return o
	}
	result, e := androidops.DecodeResult(x.Stdout, request, o.OperationID)
	if e != nil {
		o.Status, o.Detail = "invalid_result", "typed result failed validation against the exact request"
		return o
	}
	o.Result = &result
	return o
}

// UploadAPK streams the pinned APK through the file-stream channel and
// returns the committed receipt required by typed install.
func (a ClientAPI) UploadAPK(ctx context.Context, name, machine, fileName string, apk []byte, sum string) (Upload, error) {
	var u Upload
	if !guestfile.ValidName(fileName) {
		return u, errors.New("invalid upload name")
	}
	// A prepared or committed retry skips payload streaming entirely.
	if len(apk) == 0 || int64(len(apk)) > guestfilestream.MaxFileBytes || guestfile.ContentHash(apk) != sum {
		return u, errors.New("APK bytes differ from the upload pin or exceed the stream limit")
	}
	t, e := a.C.CreateFileTransfer(ctx, name, a.Project, machine, userclient.FileTransferInput{Action: "put", Name: fileName, Size: int64(len(apk)), ContentSHA256: sum})
	if e != nil {
		return u, e
	}
	if t.Phase != "committed" {
		if t, e = a.C.FileTransferAction(ctx, a.Project, machine, t.ID, "prepare"); e != nil {
			return u, e
		}
		// Record discovery before streaming or committing. A lost Commit
		// reply must not allow a retry to accept a different guest command.
		if e = a.C.PinFileTransfer(name, a.Project, machine, t); e != nil {
			return u, e
		}
	}
	// Prepare may recover a prior Commit through guest lookup.
	if t.Phase != "committed" {
		if t.Phase == "allocated" {
			if _, e = a.C.StreamFileTransfer(ctx, a.Project, machine, t, bytes.NewReader(apk), nil); e != nil {
				return u, e
			}
		} else if t.Phase != "prepared" {
			return u, errors.New("upload is not writable: " + t.Phase)
		}
		if t, e = a.C.FileTransferAction(ctx, a.Project, machine, t.ID, "commit"); e != nil {
			return u, e
		}
		if e = a.C.PinFileTransfer(name, a.Project, machine, t); e != nil {
			return u, e
		}
	}
	if t.Phase != "committed" || t.Command == nil || t.Descriptor == nil || t.Receipt == nil || t.Receipt.State != "committed" {
		return u, errors.New("upload not committed: " + t.Phase)
	}
	u.TransferID = t.ID
	u.Upload = androidops.Upload{Command: *t.Command, Descriptor: *t.Descriptor, Receipt: *t.Receipt}
	if !u.Upload.Valid() || u.Upload.Descriptor.ContentSHA256 != sum {
		return Upload{}, errors.New("committed upload receipt differs from the pinned APK")
	}
	return u, nil
}

// OpenViewer creates a control desktop session, attaches through the gateway
// and completes the RFB handshake against the signed native geometry.
func (a ClientAPI) OpenViewer(ctx context.Context, machine, orientation string) (Viewer, error) {
	w, h := 720, 1280
	if orientation == "landscape" {
		w, h = 1280, 720
	}
	raw, e := a.C.CreateDesktop(ctx, a.Project, machine, randomKey(), "control", orientation)
	var created struct {
		Desktop struct {
			ID string `json:"id"`
		} `json:"desktop"`
	}
	if e = decodeInto(raw, e, &created); e != nil {
		return nil, e
	}
	if created.Desktop.ID == "" {
		return nil, errors.New("desktop response lacks identity")
	}
	revoke := func() {
		c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		a.C.RevokeDesktop(c, a.Project, machine, created.Desktop.ID)
	}
	// One ticket and one attachment; an unavailable display fails closed.
	conn, e := a.C.AttachDesktop(ctx, a.Project, machine, created.Desktop.ID)
	if e != nil {
		revoke()
		return nil, e
	}
	return NewRFBViewer(conn, w, h, revoke)
}

// RawAccess submits a well-formed generic request that must be refused for
// Android before admission (no durable row is created on refusal).
func (a ClientAPI) RawAccess(ctx context.Context, machine, kind string) (*userclient.APIError, error) {
	key := randomKey()
	var body any
	switch kind {
	case "exec":
		body = map[string]any{"key": key, "argv": []string{"/bin/true"}, "env": []string{}, "cwd": "/", "timeout_ms": 1000, "max_output_bytes": 1024}
	case "files":
		data := []byte("x")
		body = map[string]any{"key": key, "action": "put", "name": "probe", "size": 1, "content_sha256": guestfile.ContentHash(data), "data": data, "timeout_ms": 1000}
	case "terminals":
		body = map[string]any{"key": key, "open_spec": map[string]int{"rows": 24, "cols": 80, "idle_timeout_ms": 60000, "max_lifetime_ms": 120000}}
	case "previews":
		body = map[string]any{"key": key, "port": 8080}
	default:
		return nil, errors.New("unknown raw access kind")
	}
	encoded, _ := json.Marshal(body)
	return a.C.ProbeAdmission(ctx, "/v1/projects/"+a.Project+"/machines/"+machine+"/"+kind, encoded)
}

// ClientForeign probes with a separate authenticated non-member identity.
type ClientForeign struct{ C *userclient.Client }

func (f ClientForeign) Probe(ctx context.Context, project, machine string) (*userclient.APIError, *userclient.APIError, error) {
	read, e := f.C.ProbeRead(ctx, "/v1/projects/"+project+"/machines")
	if e != nil {
		return nil, nil, e
	}
	body, _ := json.Marshal(userclient.AndroidActionInput{Key: randomKey(), Action: "describe"})
	action, e := f.C.ProbeAdmission(ctx, "/v1/projects/"+project+"/machines/"+machine+"/android/actions", body)
	return read, action, e
}

// NetProber dials TCP with a short timeout.
type NetProber struct{ Timeout time.Duration }

func (p NetProber) Dial(ctx context.Context, address string) error {
	t := p.Timeout
	if t == 0 {
		t = 5 * time.Second
	}
	c, e := (&net.Dialer{Timeout: t}).DialContext(ctx, "tcp", address)
	if e == nil {
		c.Close()
	}
	return e
}
