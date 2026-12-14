package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestfile"
)

type FileInput struct {
	Action        string `json:"action"`
	Name          string `json:"name"`
	Size          int    `json:"size"`
	ContentSHA256 string `json:"content_sha256,omitempty"`
	Data          []byte `json:"data,omitempty"`
	TimeoutMS     int    `json:"timeout_ms"`
}
type FileRecord struct {
	ID               string            `json:"id"`
	ProjectID        string            `json:"project_id"`
	MachineID        string            `json:"machine_id"`
	StartOperationID string            `json:"start_operation_id"`
	CommandSHA256    string            `json:"command_sha256"`
	Status           string            `json:"status"`
	IssuedAt         time.Time         `json:"issued_at"`
	ExpiresAt        time.Time         `json:"expires_at"`
	PrivateUntil     time.Time         `json:"private_until"`
	Result           *guestfile.Result `json:"result,omitempty"`
}
type FileCompletion struct {
	FileID        string    `json:"file_id"`
	CommandSHA256 string    `json:"command_sha256"`
	ResultSHA256  string    `json:"result_sha256"`
	ReceivedAt    time.Time `json:"received_at"`
}

const fileColumns = `id,project_id,machine_id,start_operation_id,command_sha256,status,issued_at,expires_at,private_until,CASE WHEN private_until>clock_timestamp() THEN result_private ELSE NULL END`

func scanFile(row scanner) (FileRecord, error) {
	var r FileRecord
	var raw []byte
	e := row.Scan(&r.ID, &r.ProjectID, &r.MachineID, &r.StartOperationID, &r.CommandSHA256, &r.Status, &r.IssuedAt, &r.ExpiresAt, &r.PrivateUntil, &raw)
	if e != nil {
		return r, e
	}
	r.IssuedAt = r.IssuedAt.UTC()
	r.ExpiresAt = r.ExpiresAt.UTC()
	r.PrivateUntil = r.PrivateUntil.UTC()
	if !time.Now().Before(r.PrivateUntil) {
		r.Status = "expired"
	} else if r.Status == "pending" && !time.Now().Before(r.ExpiresAt) {
		r.Status = "unknown"
	}
	if len(raw) > 0 && r.Status != "expired" {
		var result guestfile.Result
		if e = json.Unmarshal(raw, &result); e != nil {
			return r, e
		}
		r.Result = &result
	}
	return r, nil
}
func (s *Store) AdmitFile(ctx context.Context, actor, project, machine, key string, input FileInput) (FileRecord, bool, error) {
	var empty FileRecord
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(machine) || !text(key, 256) {
		return empty, false, ErrInvalid
	}
	input.Data = append([]byte(nil), input.Data...)
	const placeholderID = "00000000000000000000000000000000"
	const placeholderHash = placeholderID + placeholderID
	issued := time.Unix(1, 0).UTC()
	candidate := guestfile.Command{Version: 1, FileID: placeholderID, ProjectID: placeholderID, MachineID: machine, AssignmentID: placeholderID, StartOperationID: placeholderID, StartCommandSHA256: placeholderHash, NodeID: "n", NodeGenerationSHA256: placeholderHash, MachineGeneration: 1, AssignmentEpoch: 1, Action: input.Action, Name: input.Name, Size: input.Size, ContentSHA256: input.ContentSHA256, Data: input.Data, TimeoutMS: input.TimeoutMS, IssuedAt: issued, ExpiresAt: issued.Add(guestfile.CommandLifetime)}
	if candidate.Validate() != nil {
		return empty, false, ErrInvalid
	}

	raw, e := json.Marshal(struct {
		Machine string    `json:"machine_id"`
		Input   FileInput `json:"input"`
	}{machine, input})
	if e != nil || len(raw) > guestfile.MaxEnvelopeBytes {
		return empty, false, ErrInvalid
	}
	requestHash := sha256.Sum256(raw)
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, false, e
	}
	defer tx.Rollback()
	if e = member(ctx, tx, actor, project, true); e != nil {
		return empty, false, e
	}
	// SEC-58: an unknown or foreign machine is refused like an unknown id
	// (403) before the idempotency record, so a reused key cannot turn the
	// refusal into a changed-request 409. Machine rows are never deleted or
	// moved, so a replay always passes.
	if e = machineInProject(ctx, tx, project, machine); e != nil {
		return empty, false, e
	}
	if e = execLock(ctx, tx, "guest-exec-project:"+project); e != nil {
		return empty, false, e
	}
	var old []byte
	var existing string
	e = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM machine_files WHERE project_id=$1 AND request_key=$2`, project, key).Scan(&existing, &old)
	if e == nil {
		if !bytes.Equal(old, requestHash[:]) {
			return empty, false, ErrConflict
		}
		r, e := scanFile(tx.QueryRowContext(ctx, `SELECT `+fileColumns+` FROM machine_files WHERE id=$1`, existing))
		if e != nil {
			return empty, false, e
		}
		return confirmedRelease(r, true, tx.Commit())
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return empty, false, e
	}
	c, e := execRuntime(ctx, tx, project, machine, "")
	if e != nil {
		return empty, false, e
	}
	if e = refuseRawAndroid(c); e != nil {
		return empty, false, e
	}
	if e = execLock(ctx, tx, "guest-exec-node:"+c.NodeID); e != nil {
		return empty, false, e
	}
	var total, projectPending, nodePending, machinePending int
	e = tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM machine_files WHERE project_id=$1),((SELECT count(*) FROM machine_files WHERE project_id=$1 AND completion IS NULL AND expires_at>clock_timestamp())+(SELECT count(*) FROM machine_execs WHERE project_id=$1 AND completion IS NULL AND expires_at>clock_timestamp())),((SELECT count(*) FROM machine_files WHERE node_id=$2 AND completion IS NULL AND expires_at>clock_timestamp())+(SELECT count(*) FROM machine_execs WHERE node_id=$2 AND completion IS NULL AND expires_at>clock_timestamp())),((SELECT count(*) FROM machine_files WHERE start_operation_id=$3 AND completion IS NULL AND expires_at>clock_timestamp())+(SELECT count(*) FROM machine_execs WHERE start_operation_id=$3 AND completion IS NULL AND expires_at>clock_timestamp()))`, project, c.NodeID, c.OperationID).Scan(&total, &projectPending, &nodePending, &machinePending)
	if e != nil {
		return empty, false, e
	}
	if total >= 1024 || projectPending >= 64 {
		return empty, false, ErrQuotaExceeded
	}
	if nodePending >= 2 || machinePending >= 1 {
		return empty, false, ErrConflict
	}
	identifier, e := id()
	if e != nil {
		return empty, false, e
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	command := guestfile.Command{Version: 1, FileID: identifier, ProjectID: project, MachineID: machine, AssignmentID: c.AssignmentID, StartOperationID: c.OperationID, StartCommandSHA256: c.SHA256(), NodeID: c.NodeID, NodeGenerationSHA256: c.NodeGeneration, MachineGeneration: c.Generation, AssignmentEpoch: c.Epoch, Action: input.Action, Name: input.Name, Size: input.Size, ContentSHA256: input.ContentSHA256, Data: input.Data, TimeoutMS: input.TimeoutMS, IssuedAt: now, ExpiresAt: now.Add(guestfile.CommandLifetime)}
	encoded, e := command.Canonical()
	if e != nil {
		return empty, false, ErrInvalid
	}
	hash, e := command.SHA256()
	if e != nil {
		return empty, false, ErrInvalid
	}
	r, e := scanFile(tx.QueryRowContext(ctx, `INSERT INTO machine_files(id,project_id,machine_id,requester_user_id,request_key,request_sha256,node_id,start_operation_id,assignment_id,command_sha256,issued_at,expires_at,private_until,command_private) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) RETURNING `+fileColumns, identifier, project, machine, actor, key, requestHash[:], c.NodeID, c.OperationID, c.AssignmentID, hash, now, command.ExpiresAt, command.ExpiresAt.Add(guestfile.ResultLifetime), string(encoded)))
	if e != nil {
		return empty, false, e
	}
	return confirmedRelease(r, false, tx.Commit())
}
func (s *Store) GetFile(ctx context.Context, actor, project, machine, identifier string) (FileRecord, error) {
	var empty FileRecord
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(machine) || !commandID.MatchString(identifier) {
		return empty, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	if e = member(ctx, tx, actor, project, true); e != nil {
		return empty, e
	}
	r, e := scanFile(tx.QueryRowContext(ctx, `SELECT `+fileColumns+` FROM machine_files WHERE id=$1 AND project_id=$2 AND machine_id=$3`, identifier, project, machine))
	if errors.Is(e, sql.ErrNoRows) {
		return empty, ErrUnauthorized
	}
	if e != nil {
		return empty, e
	}
	return confirmedResult(r, tx.Commit())
}
func readFileCommand(raw []byte) (guestfile.Command, error) {
	var c guestfile.Command
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if len(raw) > 2*guestfile.MaxEnvelopeBytes || d.Decode(&c) != nil || d.Decode(&struct{}{}) != io.EOF || c.Validate() != nil {
		return c, ErrConflict
	}
	return c, nil
}

// NextFile discovers only metadata under a short authenticated transaction.
// Every private delivery then repeats requester/runtime authority in the same
// quota -> node -> machine lock order as admission, and authenticates again.
// A revoked first candidate cannot disclose its payload or starve another job.
func (s *Store) NextFile(ctx context.Context, leaf *x509.Certificate) (*guestfile.Command, error) {
	type candidate struct{ id, actor, project, machine, start string }
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	node, e := execNode(ctx, tx, leaf)
	if e != nil {
		tx.Rollback()
		return nil, e
	}
	rows, e := tx.QueryContext(ctx, `SELECT id,requester_user_id,project_id,machine_id,start_operation_id FROM machine_files WHERE node_id=$1 AND completion IS NULL AND expires_at>clock_timestamp() AND command_private IS NOT NULL ORDER BY issued_at,id LIMIT 64`, node)
	if e != nil {
		tx.Rollback()
		return nil, e
	}
	candidates := []candidate{}
	for rows.Next() {
		var v candidate
		if e = rows.Scan(&v.id, &v.actor, &v.project, &v.machine, &v.start); e != nil {
			rows.Close()
			tx.Rollback()
			return nil, e
		}
		candidates = append(candidates, v)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		tx.Rollback()
		return nil, e
	}
	if e = tx.Commit(); e != nil {
		return nil, e
	}
	for _, v := range candidates {
		command, e := s.deliverFile(ctx, leaf, node, v.id, v.actor, v.project, v.machine, v.start)
		if errors.Is(e, ErrUnauthorized) || errors.Is(e, ErrConflict) || errors.Is(e, ErrNoCapacity) {
			continue
		}
		if e != nil {
			return nil, e
		}
		if command != nil {
			return command, nil
		}
	}
	return nil, nil
}
func (s *Store) deliverFile(ctx context.Context, leaf *x509.Certificate, node, identifier, actor, project, machine, start string) (*guestfile.Command, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	if e = member(ctx, tx, actor, project, true); e != nil {
		return nil, e
	}
	current, e := execRuntime(ctx, tx, project, machine, start)
	if e != nil {
		return nil, e
	}
	if current.NodeID != node {
		return nil, ErrConflict
	}
	if e = authenticate(ctx, tx, leaf, node); e != nil {
		return nil, e
	}
	var raw []byte
	var stored string
	e = tx.QueryRowContext(ctx, `SELECT command_private,command_sha256 FROM machine_files WHERE id=$1 AND node_id=$2 AND requester_user_id=$3 AND project_id=$4 AND machine_id=$5 AND start_operation_id=$6 AND completion IS NULL AND expires_at>clock_timestamp() AND command_private IS NOT NULL`, identifier, node, actor, project, machine, start).Scan(&raw, &stored)
	if errors.Is(e, sql.ErrNoRows) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	c, e := readFileCommand(raw)
	if e != nil {
		return nil, e
	}
	hash, e := c.SHA256()
	if e != nil || hash != stored || c.FileID != identifier || c.NodeID != node || c.ProjectID != project || c.MachineID != machine || c.StartOperationID != start || c.ValidateAt(time.Now()) != nil || !fileMatchesRuntime(c, current) {
		return nil, ErrConflict
	}
	if e = tx.Commit(); e != nil {
		return nil, e
	}
	return &c, nil
}
func (s *Store) AuthorizeFile(ctx context.Context, leaf *x509.Certificate, identifier, hash string) (executiongrant.Grant, error) {
	var empty executiongrant.Grant
	if !commandID.MatchString(identifier) || !commandHash.MatchString(hash) {
		return empty, ErrInvalid
	}
	if s.signer == nil {
		return empty, ErrNoCapacity
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	// Resolve first, but lock certificate after machine, matching lifecycle order.
	node, e := resolveNode(ctx, tx, leaf)
	if e != nil {
		return empty, e
	}
	var raw []byte
	var actor, project, machine, start, stored string
	e = tx.QueryRowContext(ctx, `SELECT command_private,requester_user_id,project_id,machine_id,start_operation_id,command_sha256 FROM machine_files WHERE id=$1 AND node_id=$2 AND completion IS NULL AND expires_at>clock_timestamp()`, identifier, node).Scan(&raw, &actor, &project, &machine, &start, &stored)
	if errors.Is(e, sql.ErrNoRows) {
		return empty, ErrConflict
	}
	if e != nil {
		return empty, e
	}
	if hash != stored {
		return empty, ErrConflict
	}
	if e = member(ctx, tx, actor, project, true); e != nil {
		return empty, e
	}
	c, e := readFileCommand(raw)
	if e != nil {
		return empty, e
	}
	current, e := execRuntime(ctx, tx, project, machine, start)
	if e != nil {
		return empty, e
	}
	if e = authenticate(ctx, tx, leaf, node); e != nil {
		return empty, e
	}
	actualHash, hashErr := c.SHA256()
	if hashErr != nil || actualHash != hash || c.FileID != identifier || c.ProjectID != project || !fileMatchesRuntime(c, current) {
		return empty, ErrConflict
	}
	if e = c.ValidateAt(time.Now()); e != nil {
		return empty, ErrConflict
	}
	grant, e := s.signer.SignFile(hash, node, c.NodeGenerationSHA256, c.StartOperationID, c.FileID, time.Now())
	if e != nil {
		return empty, e
	}
	return confirmedResult(grant, tx.Commit())
}
func (s *Store) CompleteFile(ctx context.Context, leaf *x509.Certificate, c guestfile.Command, r guestfile.Result) (FileCompletion, error) {
	var empty FileCompletion
	if c.Validate() != nil || r.ValidateFor(c) != nil {
		return empty, ErrInvalid
	}
	hash, _ := c.SHA256()
	r.StartedAt = r.StartedAt.UTC()
	r.CompletedAt = r.CompletedAt.UTC()
	raw, e := json.Marshal(r)
	if e != nil {
		return empty, e
	}
	sum := sha256.Sum256(raw)
	resultHash := hex.EncodeToString(sum[:])
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	node, e := execNode(ctx, tx, leaf)
	if e != nil {
		return empty, e
	}
	var stored, oldHash string
	var old []byte
	var retain time.Time
	e = tx.QueryRowContext(ctx, `SELECT command_sha256,COALESCE(result_sha256,''),completion,private_until FROM machine_files WHERE id=$1 AND node_id=$2 AND project_id=$3 AND machine_id=$4 AND start_operation_id=$5 AND assignment_id=$6 FOR UPDATE`, c.FileID, node, c.ProjectID, c.MachineID, c.StartOperationID, c.AssignmentID).Scan(&stored, &oldHash, &old, &retain)
	if errors.Is(e, sql.ErrNoRows) {
		return empty, ErrUnauthorized
	}
	if e != nil {
		return empty, e
	}
	if hash != stored || c.NodeID != node {
		return empty, ErrConflict
	}
	if old != nil {
		if oldHash != resultHash {
			return empty, ErrConflict
		}
		var receipt FileCompletion
		if e = json.Unmarshal(old, &receipt); e != nil {
			return empty, e
		}
		return confirmedResult(receipt, tx.Commit())
	}
	receipt := FileCompletion{c.FileID, hash, resultHash, time.Now().UTC().Truncate(time.Microsecond)}
	receiptJSON, _ := json.Marshal(receipt)
	_, e = tx.ExecContext(ctx, `UPDATE machine_files SET status=$2,result_sha256=$3,completion=$4,result_private=CASE WHEN private_until>clock_timestamp() THEN $5::jsonb ELSE NULL END,command_private=CASE WHEN private_until>clock_timestamp() THEN command_private ELSE NULL END WHERE id=$1`, c.FileID, r.Status, resultHash, string(receiptJSON), string(raw))
	if e != nil {
		return empty, e
	}
	return confirmedResult(receipt, tx.Commit())
}
func (s *Store) PurgeFilePrivate(ctx context.Context, limit int) (int64, error) {
	if limit < 1 || limit > 1024 {
		return 0, ErrInvalid
	}
	result, e := s.db.ExecContext(ctx, `WITH expired AS (SELECT id FROM machine_files WHERE private_until<=clock_timestamp() AND (command_private IS NOT NULL OR result_private IS NOT NULL) ORDER BY private_until,id LIMIT $1 FOR UPDATE SKIP LOCKED) UPDATE machine_files SET command_private=NULL,result_private=NULL FROM expired WHERE machine_files.id=expired.id`, limit)
	if e != nil {
		return 0, e
	}
	return result.RowsAffected()
}

func fileMatchesRuntime(c guestfile.Command, current Command) bool {
	return c.MachineID == current.MachineID && c.AssignmentID == current.AssignmentID && c.StartOperationID == current.OperationID && c.StartCommandSHA256 == current.SHA256() && c.NodeID == current.NodeID && c.NodeGenerationSHA256 == current.NodeGeneration && c.MachineGeneration == current.Generation && c.AssignmentEpoch == current.Epoch
}
