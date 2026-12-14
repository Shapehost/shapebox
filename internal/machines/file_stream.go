package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestdesktop"
	"github.com/shapehost/shapebox/internal/guestfile"
	fs "github.com/shapehost/shapebox/internal/guestfilestream"
	"time"
)

type FileTransferInput struct {
	Action        string `json:"action"`
	Name          string `json:"name"`
	Size          int64  `json:"size"`
	ContentSHA256 string `json:"content_sha256,omitempty"`
	MaxBytes      int64  `json:"max_bytes"`
}

func (i FileTransferInput) valid() bool {
	if !guestfile.ValidName(i.Name) {
		return false
	}
	if i.Action == fs.ActionPut {
		return i.Size >= 0 && i.Size <= fs.MaxFileBytes && i.MaxBytes == 0 && commandHash.MatchString(i.ContentSHA256)
	}
	return i.Action == fs.ActionGet && i.Size == 0 && i.ContentSHA256 == "" && i.MaxBytes > 0 && i.MaxBytes <= fs.MaxFileBytes
}

type FileTransfer struct {
	WarmCleanup        *fs.WarmCleanup     `json:"-"`
	ID                 string              `json:"id"`
	UserID             string              `json:"-"`
	AuthSessionID      string              `json:"-"`
	Input              FileTransferInput   `json:"input"`
	Discovery          fs.Discovery        `json:"discovery"`
	Result             *fs.DiscoveryResult `json:"discovery_result,omitempty"`
	Command            *fs.Command         `json:"command,omitempty"`
	Descriptor         *fs.Descriptor      `json:"descriptor,omitempty"`
	Receipt            *fs.Receipt         `json:"receipt,omitempty"`
	Phase              string              `json:"phase"`
	CreatedAt          time.Time           `json:"created_at"`
	ExpiresAt          time.Time           `json:"expires_at"`
	DiscoveryExpiresAt time.Time           `json:"discovery_expires_at"`
}

func scanTransfer(row scanner) (FileTransfer, error) {
	var r FileTransfer
	var raw []byte
	var u, a string
	e := row.Scan(&raw, &u, &a)
	if e != nil {
		return r, e
	}
	if desktopDecode(raw, &r) != nil || !r.Input.valid() || r.Discovery.Validate() != nil || r.ID != r.Discovery.TransferID {
		return r, ErrConflict
	}
	r.UserID = u
	r.AuthSessionID = a
	if r.Command != nil && r.Command.Validate() != nil {
		return r, ErrConflict
	}
	if r.Descriptor != nil && (r.Command == nil || !r.Descriptor.ValidFor(*r.Command)) {
		return r, ErrConflict
	}
	return r, nil
}
func transferRuntime(project string, c Command) fs.Runtime {
	return fs.Runtime{ProjectID: project, MachineID: c.MachineID, AssignmentID: c.AssignmentID, StartOperationID: c.OperationID, StartCommandSHA256: c.SHA256(), NodeID: c.NodeID, NodeGenerationSHA256: c.NodeGeneration, MachineGeneration: c.Generation, AssignmentEpoch: c.Epoch}
}
func transferLoad(ctx context.Context, tx *sql.Tx, p auth.Principal, project, machine, identifier string, fresh bool) (FileTransfer, error) {
	var empty FileTransfer
	if !commandID.MatchString(identifier) || !commandID.MatchString(machine) {
		return empty, ErrInvalid
	}
	r, e := scanTransfer(tx.QueryRowContext(ctx, `SELECT body,user_id,auth_session_id FROM file_transfers WHERE id=$1 AND project_id=$2 AND machine_id=$3`, identifier, project, machine))
	if e != nil {
		return empty, ErrUnauthorized
	}
	if r.UserID != p.User.ID || r.AuthSessionID != p.SessionID {
		return empty, ErrUnauthorized
	}
	if e = desktopPrincipal(ctx, tx, p, project, guestdesktop.ModeControl); e != nil {
		return empty, e
	}
	if fresh {
		c, e := execRuntime(ctx, tx, project, machine, "")
		if e != nil {
			return empty, e
		}
		if transferRuntime(project, c) != r.Discovery.Runtime {
			return empty, ErrGenerationChanged
		}
	}
	expectedDiscovery := r.Discovery
	r, e = scanTransfer(tx.QueryRowContext(ctx, `SELECT body,user_id,auth_session_id FROM file_transfers WHERE id=$1 FOR UPDATE`, identifier))
	if e != nil {
		return empty, e
	}
	if r.Discovery != expectedDiscovery || r.UserID != p.User.ID || r.AuthSessionID != p.SessionID {
		return empty, ErrConflict
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return empty, e
	}
	if fresh && (!now.Before(r.ExpiresAt) || r.Phase == "releasing" || r.Phase == "released" || r.Phase == "canceled") {
		return empty, ErrStreamEnded
	}
	return r, nil
}
func saveTransfer(ctx context.Context, tx *sql.Tx, r FileTransfer) error {
	r.WarmCleanup = nil // Delivery authority is ephemeral; never rewrite the stored command.
	raw, e := json.Marshal(r)
	if e != nil || len(raw) > fs.MaxMetadataBytes {
		return ErrInvalid
	}
	// ended_at records when the transfer stopped being live (BRW-05); the
	// terminal phases never return to an open one.
	ended := r.Phase == "released" || r.Phase == "committed" || r.Phase == "canceled"
	_, e = tx.ExecContext(ctx, `UPDATE file_transfers SET body=$2,ended_at=CASE WHEN $3 THEN COALESCE(ended_at,clock_timestamp()) ELSE ended_at END WHERE id=$1`, r.ID, string(raw), ended)
	return e
}
func (s *Store) CreateFileTransfer(ctx context.Context, p auth.Principal, project, machine, key string, input FileTransferInput) (FileTransfer, bool, error) {
	var empty FileTransfer
	if !input.valid() || !text(key, 256) || !commandID.MatchString(machine) {
		return empty, false, ErrInvalid
	}
	raw, _ := json.Marshal(struct {
		Machine string
		Input   FileTransferInput
	}{machine, input})
	hash := sha256.Sum256(raw)
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, false, e
	}
	defer tx.Rollback()
	if e = desktopPrincipal(ctx, tx, p, project, guestdesktop.ModeControl); e != nil {
		return empty, false, e
	}
	// SEC-58: an unknown or foreign machine is refused like an unknown id
	// (403) before the idempotency record, so a reused key cannot turn the
	// refusal into a changed-request 409. Machine rows are never deleted or
	// moved, so a replay always passes.
	if e = machineInProject(ctx, tx, project, machine); e != nil {
		return empty, false, e
	}
	if e = execLock(ctx, tx, "file-transfer-project:"+project); e != nil {
		return empty, false, e
	}
	var old string
	var oldhash []byte
	e = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM file_transfers WHERE project_id=$1 AND request_key=$2`, project, key).Scan(&old, &oldhash)
	if e == nil {
		if !bytes.Equal(oldhash, hash[:]) {
			return empty, false, ErrConflict
		}
		r, e := transferLoad(ctx, tx, p, project, machine, old, false)
		if e != nil {
			return empty, false, e
		}
		return confirmedRelease(r, true, tx.Commit())
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return empty, false, e
	}
	if e = sessionKeyPruned(ctx, tx, "file_transfer", project, key); e != nil {
		return empty, false, e
	}
	c, e := execRuntime(ctx, tx, project, machine, "")
	if e != nil {
		return empty, false, e
	}
	if e = execLock(ctx, tx, "file-transfer-node:"+c.NodeID); e != nil {
		return empty, false, e
	}
	// BRW-05: every bound counts live transfers only. A transfer of a deleted
	// machine is ended (ended_at) and no longer holds its node's share.
	var projectLive, active, nodeActive int
	e = tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM file_transfers WHERE project_id=$1 AND `+transferLive+`),(SELECT count(*) FROM file_transfers WHERE machine_id=$2 AND `+transferLive+`),(SELECT count(*) FROM file_transfers WHERE node_id=$3 AND `+transferLive+`)`, project, machine, c.NodeID).Scan(&projectLive, &active, &nodeActive)
	if e != nil {
		return empty, false, e
	}
	if projectLive >= MaxSessionProjectRecords || active >= 1 || nodeActive >= 2 {
		return empty, false, ErrQuotaExceeded
	}
	identifier, e := id()
	if e != nil {
		return empty, false, e
	}
	challenge, e := id()
	if e != nil {
		return empty, false, e
	}
	var now, until time.Time
	e = tx.QueryRowContext(ctx, `SELECT observed_at,LEAST(observed_at+interval '10 minutes',expires_at) FROM auth_sessions CROSS JOIN (SELECT clock_timestamp() AS observed_at OFFSET 0) observed WHERE id=$1`, p.SessionID).Scan(&now, &until)
	if e != nil {
		return empty, false, e
	}
	r := FileTransfer{ID: identifier, UserID: p.User.ID, AuthSessionID: p.SessionID, Input: input, Discovery: fs.Discovery{Version: 2, TransferID: identifier, ChallengeID: challenge, Runtime: transferRuntime(project, c)}, Phase: "pending_discovery", CreatedAt: now.UTC(), ExpiresAt: until.UTC(), DiscoveryExpiresAt: now.UTC().Add(time.Minute)}
	raw, _ = json.Marshal(r)
	_, e = tx.ExecContext(ctx, `INSERT INTO file_transfers(id,project_id,machine_id,user_id,auth_session_id,node_id,request_key,request_sha256,body) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, identifier, project, machine, p.User.ID, p.SessionID, c.NodeID, key, hash[:], string(raw))
	if e != nil {
		return empty, false, e
	}
	return confirmedRelease(r, false, tx.Commit())
}
func (s *Store) GetFileTransfer(ctx context.Context, p auth.Principal, project, machine, id string) (FileTransfer, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return FileTransfer{}, e
	}
	defer tx.Rollback()
	r, e := transferLoad(ctx, tx, p, project, machine, id, false)
	if e != nil {
		return FileTransfer{}, e
	}
	return confirmedResult(r, tx.Commit())
}
func (s *Store) FileTransferDiscovery(ctx context.Context, p auth.Principal, project, machine, id string) (fs.Discovery, executiongrant.Grant, error) {
	var d fs.Discovery
	var g executiongrant.Grant
	if s.signer == nil {
		return d, g, ErrNoCapacity
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return d, g, e
	}
	defer tx.Rollback()
	r, e := transferLoad(ctx, tx, p, project, machine, id, true)
	if e != nil {
		return d, g, e
	}
	var now time.Time
	e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now)
	if e != nil {
		return d, g, e
	}
	until := now.Add(30 * time.Second)
	if r.DiscoveryExpiresAt.Before(until) {
		until = r.DiscoveryExpiresAt
	}
	if r.ExpiresAt.Before(until) {
		until = r.ExpiresAt
	}
	if e := rebootUnfenced(ctx, tx, r.Discovery.MachineID); e != nil {
		return d, g, e
	}
	g, e = s.signer.SignFileStreamDiscovery(r.Discovery, now, until)
	if e != nil {
		return d, executiongrant.Grant{}, e
	}
	_, e = tx.ExecContext(ctx, `UPDATE file_transfers SET discovery_authorized_at=COALESCE(discovery_authorized_at,clock_timestamp()) WHERE id=$1`, id)
	if e != nil {
		return d, executiongrant.Grant{}, e
	}
	if e = tx.Commit(); e != nil {
		return d, executiongrant.Grant{}, e
	}
	return r.Discovery, g, nil
}
func (s *Store) CompleteFileTransferDiscovery(ctx context.Context, leaf *x509.Certificate, result fs.DiscoveryResult) (FileTransfer, error) {
	var empty FileTransfer
	if !result.ValidFor(result.Discovery) {
		return empty, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	node, e := resolveNode(ctx, tx, leaf)
	if e != nil || node != result.Discovery.NodeID {
		return empty, ErrUnauthorized
	}
	stored, e := scanTransfer(tx.QueryRowContext(ctx, `SELECT body,user_id,auth_session_id FROM file_transfers WHERE id=$1`, result.Discovery.TransferID))
	if e != nil {
		return empty, e
	}
	p := auth.Principal{User: auth.User{ID: stored.UserID}, SessionID: stored.AuthSessionID}
	r, e := transferLoad(ctx, tx, p, result.Discovery.ProjectID, result.Discovery.MachineID, stored.ID, true)
	if e != nil {
		return empty, e
	}
	authenticated, e := enrollment.LockIdentity(ctx, tx, leaf)
	if e != nil || authenticated != node {
		return empty, ErrUnauthorized
	}
	if r.Discovery != result.Discovery {
		return empty, ErrConflict
	}
	if r.Result != nil {
		if *r.Result != result {
			return empty, ErrConflict
		}
		return confirmedResult(r, tx.Commit())
	}
	var boot string
	e = tx.QueryRowContext(ctx, `SELECT report->'status'->>'guest_boot_id' FROM machine_runtime_observations WHERE operation_id=$1 AND COALESCE(report->'status'->>'guest_boot_id','')<>'' ORDER BY received_at,report_key LIMIT 1`, r.Discovery.StartOperationID).Scan(&boot)
	if e != nil || boot != result.GuestBootID {
		return empty, ErrConflict
	}
	var allowed bool
	e = tx.QueryRowContext(ctx, `SELECT discovery_authorized_at IS NOT NULL AND clock_timestamp()<$2 FROM file_transfers WHERE id=$1`, r.ID, r.DiscoveryExpiresAt).Scan(&allowed)
	if e != nil || !allowed {
		return empty, ErrConflict
	}
	runtime := r.Discovery.Runtime
	runtime.GuestBootID = result.GuestBootID
	runtime.AgentEpoch = result.AgentEpoch
	c := fs.Command{Version: 2, Runtime: runtime, TransferID: r.ID, Action: r.Input.Action, Name: r.Input.Name, Size: r.Input.Size, MaxBytes: r.Input.MaxBytes, ContentSHA256: r.Input.ContentSHA256, IssuedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt}
	if c.Validate() != nil {
		return empty, ErrConflict
	}
	r.Result = &result
	r.Command = &c
	r.Phase = "ready"
	if e = saveTransfer(ctx, tx, r); e != nil {
		return empty, e
	}
	return confirmedResult(r, tx.Commit())
}

func (s *Store) AuthorizeFileTransfer(ctx context.Context, p auth.Principal, project, machine, id, scope, attachment string) (FileTransfer, executiongrant.Grant, error) {
	var empty FileTransfer
	var g executiongrant.Grant
	if s.signer == nil {
		return empty, g, ErrNoCapacity
	}
	historical := scope == executiongrant.FileStreamReleaseScope || scope == executiongrant.FileStreamLookupScope
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, g, e
	}
	defer tx.Rollback()
	r, e := transferLoad(ctx, tx, p, project, machine, id, !historical)
	if e != nil {
		return empty, g, e
	}
	if r.Command == nil {
		return empty, g, ErrConflict
	}
	var d *fs.Descriptor
	switch scope {
	case executiongrant.FileStreamPrepareScope:
		if r.Phase != "ready" && r.Phase != "allocated" && r.Phase != "prepared" {
			return empty, g, ErrConflict
		}
	case executiongrant.FileStreamWriteScope:
		if r.Phase != "allocated" || r.Input.Action != "put" {
			return empty, g, ErrConflict
		}
		d = r.Descriptor
	case executiongrant.FileStreamReadScope:
		if r.Phase != "prepared" || r.Input.Action != "get" {
			return empty, g, ErrConflict
		}
		d = r.Descriptor
	case executiongrant.FileStreamCommitScope:
		if r.Phase != "prepared" && r.Phase != "committed" {
			return empty, g, ErrConflict
		}
		d = r.Descriptor
	case executiongrant.FileStreamLookupScope:
	case executiongrant.FileStreamReleaseScope:
		if r.Phase != "releasing" && r.Phase != "released" {
			return empty, g, ErrConflict
		}
	default:
		return empty, g, ErrInvalid
	}
	var now, until time.Time
	e = tx.QueryRowContext(ctx, `SELECT observed_at,LEAST(observed_at+interval '30 seconds',expires_at) FROM auth_sessions CROSS JOIN (SELECT clock_timestamp() AS observed_at OFFSET 0) observed WHERE id=$1`, p.SessionID).Scan(&now, &until)
	if e != nil {
		return empty, g, e
	}
	if !historical && r.ExpiresAt.Before(until) {
		until = r.ExpiresAt
	}
	if scope == executiongrant.FileStreamWriteScope || scope == executiongrant.FileStreamReadScope {
		var live bool
		e = tx.QueryRowContext(ctx, `SELECT attachment_id=$2 AND attachment_expires_at>clock_timestamp() FROM file_transfers WHERE id=$1`, id, attachment).Scan(&live)
		if e != nil || !live {
			return empty, g, ErrStreamRevoked
		}
		e = tx.QueryRowContext(ctx, `UPDATE file_transfers SET attachment_expires_at=$2 WHERE id=$1 AND attachment_id=$3 AND attachment_expires_at>clock_timestamp() AND $2>clock_timestamp() RETURNING clock_timestamp()`, id, until, attachment).Scan(&now)
		if errors.Is(e, sql.ErrNoRows) {
			return empty, g, ErrConflict
		}
		if e != nil {
			return empty, g, e
		}
	}
	if historical {
		g, e = s.signHistoricalFileTransfer(ctx, tx, &r, scope, now, until)
	} else {
		if e := rebootUnfenced(ctx, tx, r.Discovery.MachineID); e != nil {
			return empty, executiongrant.Grant{}, e
		}
		g, e = s.signer.SignFileStream(scope, *r.Command, d, now, until)
	}
	if e != nil {
		return empty, executiongrant.Grant{}, e
	}
	_, e = tx.ExecContext(ctx, `UPDATE file_transfers SET authorized_ops=CASE WHEN $2=ANY(authorized_ops) THEN authorized_ops ELSE array_append(authorized_ops,$2) END WHERE id=$1`, id, scope)
	if e != nil {
		return empty, executiongrant.Grant{}, e
	}
	if e = tx.Commit(); e != nil {
		return empty, executiongrant.Grant{}, e
	}
	return r, g, nil
}
func (s *Store) CompleteFileTransferStatus(ctx context.Context, leaf *x509.Certificate, scope string, status fs.Status) (FileTransfer, error) {
	var empty FileTransfer
	if status.Command.Validate() != nil || !status.ValidFor(status.Command) {
		return empty, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	node, e := enrollment.LockIdentity(ctx, tx, leaf)
	if e != nil || node != status.Command.NodeID {
		return empty, ErrUnauthorized
	}
	r, e := scanTransfer(tx.QueryRowContext(ctx, `SELECT body,user_id,auth_session_id FROM file_transfers WHERE id=$1 AND node_id=$2 FOR UPDATE`, status.Command.TransferID, node))
	if e != nil || r.Command == nil || *r.Command != status.Command {
		return empty, ErrConflict
	}
	var allowed bool
	e = tx.QueryRowContext(ctx, `SELECT $2=ANY(authorized_ops) FROM file_transfers WHERE id=$1`, r.ID, scope).Scan(&allowed)
	if e != nil || !allowed {
		return empty, ErrConflict
	}
	if r.Descriptor != nil && status.Descriptor != nil && *r.Descriptor != *status.Descriptor {
		return empty, ErrConflict
	}
	if r.Phase == "released" {
		if status.State != "released" || status.Receipt == nil || r.Receipt == nil || *status.Receipt != *r.Receipt {
			return empty, ErrConflict
		}
		return confirmedResult(r, tx.Commit())
	}
	if r.Receipt != nil && status.Receipt != nil && r.Receipt.State == status.Receipt.State && *r.Receipt != *status.Receipt {
		return empty, ErrConflict
	}
	switch status.State {
	case "reserved", "intent", "allocated":
		if scope != executiongrant.FileStreamPrepareScope || r.Input.Action != "put" || status.Descriptor == nil {
			return empty, ErrConflict
		}
		if r.Phase == "ready" || r.Phase == "allocated" {
			r.Phase = "allocated"
		}
	case "prepared":
		if scope != executiongrant.FileStreamPrepareScope && scope != executiongrant.FileStreamWriteScope && scope != executiongrant.FileStreamLookupScope {
			return empty, ErrConflict
		}
		if status.Descriptor == nil {
			return empty, ErrConflict
		}
		if r.Phase != "releasing" && r.Phase != "committed" {
			r.Phase = "prepared"
		}
	case "committed":
		if scope != executiongrant.FileStreamCommitScope && scope != executiongrant.FileStreamLookupScope {
			return empty, ErrConflict
		}
		if status.Receipt == nil {
			return empty, ErrConflict
		}
		if r.Phase != "releasing" {
			r.Phase = "committed"
		}
		r.Receipt = status.Receipt
	case "streamed":
		if scope != executiongrant.FileStreamReadScope || r.Input.Action != "get" {
			return empty, ErrConflict
		}
	case "released":
		// A commit ends released only when the guest definitively refused
		// the publish (BRW-83): its receipt carries the typed failure.
		refused := scope == executiongrant.FileStreamCommitScope && r.Input.Action == "put" && status.Receipt != nil && status.Receipt.Failure != ""
		if scope != executiongrant.FileStreamReleaseScope && scope != executiongrant.FileStreamLookupScope && !refused {
			return empty, ErrConflict
		}
		if status.Receipt == nil {
			return empty, ErrConflict
		}
		r.Phase = "released"
		r.Receipt = status.Receipt
		// A reserved PUT descriptor is an expectation, not a verified stage.
		// Preserve exactly the descriptor covered by the release receipt.
		r.Descriptor = status.Descriptor
	default:
		return empty, ErrConflict
	}
	if status.Descriptor != nil {
		r.Descriptor = status.Descriptor
	}
	if e = saveTransfer(ctx, tx, r); e != nil {
		return empty, e
	}
	return confirmedResult(r, tx.Commit())
}
func (s *Store) ReleaseFileTransfer(ctx context.Context, p auth.Principal, project, machine, id string) (FileTransfer, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return FileTransfer{}, e
	}
	defer tx.Rollback()
	r, e := transferLoad(ctx, tx, p, project, machine, id, false)
	if e != nil {
		return FileTransfer{}, e
	}
	if r.Phase == "committed" || r.Phase == "canceled" {
		return confirmedResult(r, tx.Commit())
	}
	if r.Phase != "released" {
		r.Phase = "releasing"
		if r.Command == nil {
			r.Phase = "canceled"
		}
		if e = saveTransfer(ctx, tx, r); e != nil {
			return FileTransfer{}, e
		}
		_, e = tx.ExecContext(ctx, `UPDATE file_transfers SET ticket_hash=NULL,attachment_expires_at=NULL WHERE id=$1`, id)
		if e != nil {
			return FileTransfer{}, e
		}
	}
	return confirmedResult(r, tx.Commit())
}
