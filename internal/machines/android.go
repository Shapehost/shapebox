package machines

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/shapehost/shapebox/internal/androidops"
	"github.com/shapehost/shapebox/internal/androidruntime"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/guestdesktop"
	"github.com/shapehost/shapebox/internal/guestexec"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

type AndroidInput struct {
	Orientation  string              `json:"orientation,omitempty"`
	DisplayEpoch string              `json:"display_epoch,omitempty"`
	Text         string              `json:"text,omitempty"`
	Action       string              `json:"action"`
	Binding      *androidops.Binding `json:"binding,omitempty"`
	TransferID   string              `json:"transfer_id,omitempty"`
	Package      string              `json:"package,omitempty"`
}
type androidAdmission struct {
	Session string       `json:"session"`
	Input   AndroidInput `json:"input"`
}

func androidPrincipal(ctx context.Context, tx *sql.Tx, actor, session, project string) error {
	return desktopPrincipal(ctx, tx, auth.Principal{User: auth.User{ID: actor}, SessionID: session}, project, guestdesktop.ModeControl)
}
func (s *Store) AdmitAndroid(ctx context.Context, p auth.Principal, project, machine, key string, in AndroidInput) (ExecRecord, bool, error) {
	q := androidops.Request{Version: 1, DeviceID: machine, Action: in.Action, Binding: in.Binding, Package: in.Package, Text: in.Text, Orientation: in.Orientation, DisplayEpoch: in.DisplayEpoch}
	if in.Action == "install" {
		if !commandID.MatchString(in.TransferID) || in.Binding == nil || !in.Binding.Valid() || in.Package != "" || in.Text != "" || in.Orientation != "" || in.DisplayEpoch != "" {
			return ExecRecord{}, false, ErrInvalid
		}
	} else if in.TransferID != "" || !q.Valid() {
		return ExecRecord{}, false, ErrInvalid
	}
	return s.admitExec(ctx, p.User.ID, project, machine, key, ExecInput{TimeoutMS: 30000, MaxOutputBytes: guestexec.MaxOutputBytes}, &androidAdmission{Session: p.SessionID, Input: in})
}
func prepareAndroidCommand(ctx context.Context, tx *sql.Tx, actor string, a *androidAdmission, current Command, c *guestexec.Command) error {
	if !androidRuntime(current) {
		return ErrConflict
	}
	q := androidops.Request{Version: 1, DeviceID: c.MachineID, Action: a.Input.Action, Binding: a.Input.Binding, Package: a.Input.Package, Text: a.Input.Text, Orientation: a.Input.Orientation, DisplayEpoch: a.Input.DisplayEpoch}
	if q.Action == "install" {
		transfer, err := transferLoad(ctx, tx, auth.Principal{User: auth.User{ID: actor}, SessionID: a.Session}, c.ProjectID, c.MachineID, a.Input.TransferID, true)
		if err != nil {
			return err
		}
		if transfer.Command == nil || transfer.Descriptor == nil || transfer.Receipt == nil || transfer.Phase != "committed" {
			return ErrConflict
		}
		q.Upload = &androidops.Upload{Command: *transfer.Command, Descriptor: *transfer.Descriptor, Receipt: *transfer.Receipt}
	}
	if !q.Valid() {
		return ErrInvalid
	}
	c.Version = 2
	c.Android = &q
	c.AuthSessionID = a.Session
	c.Argv = nil
	c.Env = nil
	c.Cwd = ""
	return nil
}
func (s *Store) GetAndroid(ctx context.Context, p auth.Principal, project, machine, identifier string) (ExecRecord, error) {
	var empty ExecRecord
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	if err = androidPrincipal(ctx, tx, p.User.ID, p.SessionID, project); err != nil {
		return empty, err
	}
	var raw []byte
	err = tx.QueryRowContext(ctx, `SELECT command_private FROM machine_execs WHERE id=$1 AND project_id=$2 AND machine_id=$3 AND requester_user_id=$4 AND private_until>clock_timestamp()`, identifier, project, machine, p.User.ID).Scan(&raw)
	if err != nil {
		return empty, ErrUnauthorized
	}
	c, err := readExecCommand(raw)
	if err != nil || c.Android == nil || c.AuthSessionID != p.SessionID {
		return empty, ErrUnauthorized
	}
	r, err := scanExec(tx.QueryRowContext(ctx, `SELECT `+execColumns+` FROM machine_execs WHERE id=$1`, identifier))
	if err != nil {
		return empty, err
	}
	r.AndroidRefusal = androidRefusal(c, r)
	return confirmedResult(r, tx.Commit())
}

// androidRefusal presents a completed install that the guest refused before
// the package manager ran. The result must validate against the exact typed
// request, as the node and the result recorder already required.
func androidRefusal(c guestexec.Command, r ExecRecord) *androidops.InstallRefusal {
	x := r.Result
	if c.Android == nil || c.Android.Action != "install" || r.Status != "completed" || x == nil || x.Status != "completed" || x.ExitCode == nil || *x.ExitCode != 0 || x.TimedOut || x.Canceled || x.Truncated {
		return nil
	}
	decoded, e := androidops.DecodeResult(x.Stdout, *c.Android, c.ExecID)
	if e != nil {
		return nil
	}
	return androidops.RefusalOf(decoded)
}

// Recheck the upload record as well as session authority at private delivery and
// just before the node receives its short-lived execution grant.
func androidCommandAuthority(ctx context.Context, tx *sql.Tx, actor string, c guestexec.Command) error {
	if err := androidPrincipal(ctx, tx, actor, c.AuthSessionID, c.ProjectID); err != nil {
		return err
	}
	if c.Android == nil {
		return ErrInvalid
	}
	if u := c.Android.Upload; u != nil {
		r, err := transferLoad(ctx, tx, auth.Principal{User: auth.User{ID: actor}, SessionID: c.AuthSessionID}, c.ProjectID, c.MachineID, u.Command.TransferID, true)
		if err != nil {
			return err
		}
		if r.Phase != "committed" || r.Command == nil || r.Descriptor == nil || r.Receipt == nil || *r.Command != u.Command || *r.Descriptor != u.Descriptor || *r.Receipt != u.Receipt {
			return ErrConflict
		}
	}
	return nil
}

func androidRuntime(c Command) bool {
	var a hostruntime.RuntimeArtifacts
	return json.Unmarshal(c.Artifacts, &a) == nil && c.Template.RuntimeProfile != nil && *c.Template.RuntimeProfile == hostruntime.AndroidRuntimeShape() && a.Kernel == hostruntime.AndroidKernelSHA256
}

// ErrRawAndroidAccess refuses generic guest exec, guest files, PTY terminals and
// HTTP previews on Android runtimes. Inside the guest each of these reaches
// root, the loopback ADB server and Docker, so any of them would be raw ADB at
// the ordinary control role. Raw ADB is not offered: if it is ever added it must
// be a separate, private, session-scoped capability requiring a role stronger
// than control (owner/admin/operator), never these generic routes. Bounded
// Android actions, the Android viewer and APK file streaming remain available.
var ErrRawAndroidAccess = fmt.Errorf("%w: raw guest access is not offered for Android runtimes", ErrUnauthorized)

// AndroidTemplate is the machine-readable Android block on template discovery.
type AndroidTemplate struct {
	Limitations    androidruntime.Limitations     `json:"limitations"`
	SnapshotDisks  []string                       `json:"snapshot_disks"`
	WritableMounts []androidruntime.WritableMount `json:"writable_mounts"`
	ForkDisclosure androidruntime.ForkDisclosure  `json:"fork_disclosure"`
}

func androidTemplateInfo() *AndroidTemplate {
	return &AndroidTemplate{Limitations: androidruntime.TemplateLimitations(), SnapshotDisks: androidruntime.SnapshotDisks(), WritableMounts: androidruntime.WritableMounts(), ForkDisclosure: androidruntime.AndroidForkDisclosure()}
}

// androidSpec identifies Android templates by their immutable runtime shape.
func androidSpec(spec TemplateSpec) bool {
	return spec.RuntimeProfile != nil && *spec.RuntimeProfile == hostruntime.AndroidRuntimeShape()
}

// rawAndroidGate is the Android check for terminals and previews, at creation
// and at every live operation (discovery, ticket issuance and redemption,
// attach, dispatch, renewal). Tests replace it only while building state that
// emulates sessions created before the gate was deployed; production code
// never reassigns it.
var rawAndroidGate = refuseRawAndroid

// refuseRawAndroid fails closed on either the Android shape or the Android
// kernel, so a partially matching command still cannot reach generic access.
func refuseRawAndroid(c Command) error {
	var a hostruntime.RuntimeArtifacts
	if androidSpec(c.Template) || (json.Unmarshal(c.Artifacts, &a) == nil && a.Kernel == hostruntime.AndroidKernelSHA256) {
		return ErrRawAndroidAccess
	}
	return nil
}

// ForkDisclosure returns the fork disclosure for a machine's immutable
// template: the Android disclosure for Android templates and the Linux
// disclosure for every other template. It never returns nil without an error.
// Callers use it only after an authorized restore admission has returned that
// machine.
func (s *Store) ForkDisclosure(ctx context.Context, templateID string) (*androidruntime.ForkDisclosure, error) {
	if !text(templateID, 128) {
		return nil, ErrInvalid
	}
	t, e := scanTemplate(s.db.QueryRowContext(ctx, `SELECT `+templateColumns+` FROM machine_templates WHERE id=$1`, templateID))
	if errors.Is(e, sql.ErrNoRows) {
		return nil, ErrConflict
	}
	if e != nil {
		return nil, e
	}
	d := templateForkDisclosure(t.Spec)
	return &d, nil
}

// templateForkDisclosure selects the fixed disclosure for a template spec.
func templateForkDisclosure(spec TemplateSpec) androidruntime.ForkDisclosure {
	if androidSpec(spec) {
		return androidruntime.AndroidForkDisclosure()
	}
	return LinuxForkDisclosure()
}
