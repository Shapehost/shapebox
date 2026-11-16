package machines

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/ccycv/agents-cloud/internal/androidops"
	"github.com/ccycv/agents-cloud/internal/auth"
	"github.com/ccycv/agents-cloud/internal/guestdesktop"
	"github.com/ccycv/agents-cloud/internal/guestexec"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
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
	return r, tx.Commit()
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
