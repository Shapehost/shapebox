//go:build integration

package machines

import (
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestfile"
	"reflect"
	"testing"
	"time"
)

func fileInput() FileInput {
	data := []byte{0, 1, 255}
	return FileInput{Action: "put", Name: "binary", Size: len(data), ContentSHA256: guestfile.ContentHash(data), Data: data, TimeoutMS: 1000}
}
func fileResult(c guestfile.Command) guestfile.Result {
	h, _ := c.SHA256()
	return guestfile.Result{Version: 1, FileID: c.FileID, CommandSHA256: h, Status: "completed", Size: c.Size, ContentSHA256: c.ContentSHA256, StartedAt: c.IssuedAt, CompletedAt: c.IssuedAt.Add(time.Millisecond)}
}
func TestFileAdmissionDeliveryReplayAndPrivacy(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	in := fileInput()
	rec, replayed, e := s.AdmitFile(ctx, "operator", execProject, start.MachineID, "file-key", in)
	if e != nil || replayed {
		t.Fatal(rec, e)
	}
	again, replayed, e := s.AdmitFile(ctx, "operator", execProject, start.MachineID, "file-key", in)
	if e != nil || !replayed || !reflect.DeepEqual(rec, again) {
		t.Fatal(again, e)
	}
	changed := in
	changed.Name = "different"
	if _, _, e = s.AdmitFile(ctx, "operator", execProject, start.MachineID, "file-key", changed); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	for _, actor := range []string{"viewer", "foreign", "admin"} {
		if _, e = s.GetFile(ctx, actor, execProject, start.MachineID, rec.ID); !errors.Is(e, ErrUnauthorized) {
			t.Fatal(actor, e)
		}
	}
	cmd, e := s.NextFile(ctx, cert)
	if e != nil || cmd == nil || cmd.FileID != rec.ID || !fileMatchesRuntime(*cmd, start) {
		t.Fatal(cmd, e)
	}
	grant, e := s.AuthorizeFile(ctx, cert, rec.ID, rec.CommandSHA256)
	if e != nil {
		t.Fatal(e)
	}
	if e = executiongrant.VerifyFileFor(s.signer.PublicKey(), grant, rec.CommandSHA256, start.NodeID, start.NodeGeneration, start.OperationID, rec.ID, time.Now()); e != nil {
		t.Fatal(e)
	}
	result := fileResult(*cmd)
	receipt, e := s.CompleteFile(ctx, cert, *cmd, result)
	if e != nil {
		t.Fatal(e)
	}
	receipt2, e := s.CompleteFile(ctx, cert, *cmd, result)
	if e != nil || !reflect.DeepEqual(receipt, receipt2) {
		t.Fatal(receipt2, e)
	}
	result.Status = "unknown"
	result.Size = 0
	result.ContentSHA256 = ""
	result.ErrorCode = "transport_lost"
	if _, e = s.CompleteFile(ctx, cert, *cmd, result); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE machine_files SET issued_at=issued_at-interval '1 hour',expires_at=expires_at-interval '1 hour',private_until=private_until-interval '1 hour' WHERE id=$1`, rec.ID); e != nil {
		t.Fatal(e)
	}
	got, e := s.GetFile(ctx, "operator", execProject, start.MachineID, rec.ID)
	if e != nil || got.Status != "expired" || got.Result != nil {
		t.Fatal(got, e)
	}
	if n, e := s.PurgeFilePrivate(ctx, 256); e != nil || n != 1 {
		t.Fatal(n, e)
	}
	var cleared bool
	if e = db.QueryRowContext(ctx, `SELECT command_private IS NULL AND result_private IS NULL AND completion IS NOT NULL FROM machine_files WHERE id=$1`, rec.ID).Scan(&cleared); e != nil || !cleared {
		t.Fatal(e)
	}
	_, replayed, e = s.AdmitFile(ctx, "operator", execProject, start.MachineID, "file-key", in)
	if e != nil || !replayed {
		t.Fatal(e)
	}
}
func TestFilePermissionsAndStaleDelivery(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	if _, _, e := s.AdmitFile(ctx, "viewer", execProject, start.MachineID, "denied", fileInput()); !errors.Is(e, ErrUnauthorized) {
		t.Fatal(e)
	}
	rec, _, e := s.AdmitFile(ctx, "operator", execProject, start.MachineID, "accepted", fileInput())
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.AdmitFile(ctx, "operator", execProject, start.MachineID, "second", fileInput()); !errors.Is(e, ErrConflict) {
		t.Fatal("concurrent per-machine accepted", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE project_memberships SET role='viewer' WHERE user_id='operator' AND project_id=$1`, execProject); e != nil {
		t.Fatal(e)
	}
	if c, e := s.NextFile(ctx, cert); e != nil || c != nil {
		t.Fatal("withdrawn payload delivered", c, e)
	}
	if _, e = s.AuthorizeFile(ctx, cert, rec.ID, rec.CommandSHA256); !errors.Is(e, ErrUnauthorized) {
		t.Fatal(e)
	}
	if _, e = s.GetFile(ctx, "operator", execProject, start.MachineID, rec.ID); !errors.Is(e, ErrUnauthorized) {
		t.Fatal(e)
	}
}
func TestFileAndExecSharePendingIncarnationBudget(t *testing.T) {
	for _, execFirst := range []bool{true, false} {
		t.Run(map[bool]string{true: "exec-first", false: "file-first"}[execFirst], func(t *testing.T) {
			s, _, ctx, cert, start, _ := execStoreFixture(t)
			if execFirst {
				rec, _, e := s.AdmitExec(ctx, "operator", execProject, start.MachineID, "exec", execInput())
				if e != nil {
					t.Fatal(e)
				}
				if _, _, e = s.AdmitFile(ctx, "operator", execProject, start.MachineID, "file", fileInput()); !errors.Is(e, ErrConflict) {
					t.Fatal("file ignored exec pending", e)
				}
				c, e := s.NextExec(ctx, cert)
				if e != nil || c == nil || c.ExecID != rec.ID {
					t.Fatal(e)
				}
				if _, e = s.CompleteExec(ctx, cert, *c, execResult(*c)); e != nil {
					t.Fatal(e)
				}
				if _, _, e = s.AdmitFile(ctx, "operator", execProject, start.MachineID, "file", fileInput()); e != nil {
					t.Fatal("completed exec retained slot", e)
				}
			} else {
				rec, _, e := s.AdmitFile(ctx, "operator", execProject, start.MachineID, "file", fileInput())
				if e != nil {
					t.Fatal(e)
				}
				if _, _, e = s.AdmitExec(ctx, "operator", execProject, start.MachineID, "exec", execInput()); !errors.Is(e, ErrConflict) {
					t.Fatal("exec ignored file pending", e)
				}
				c, e := s.NextFile(ctx, cert)
				if e != nil || c == nil || c.FileID != rec.ID {
					t.Fatal(e)
				}
				if _, e = s.CompleteFile(ctx, cert, *c, fileResult(*c)); e != nil {
					t.Fatal(e)
				}
				if _, _, e = s.AdmitExec(ctx, "operator", execProject, start.MachineID, "exec", execInput()); e != nil {
					t.Fatal("completed file retained slot", e)
				}
			}
		})
	}
}
func TestFileStoppedIncarnationDeniesGrantButAcceptsExactHistoricalCompletion(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	rec, _, e := s.AdmitFile(ctx, "operator", execProject, start.MachineID, "file", fileInput())
	if e != nil {
		t.Fatal(e)
	}
	c, e := s.NextFile(ctx, cert)
	if e != nil || c == nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE machines SET desired_state='stopped' WHERE id=$1`, start.MachineID); e != nil {
		t.Fatal(e)
	}
	if next, e := s.NextFile(ctx, cert); e != nil || next != nil {
		t.Fatal(next, e)
	}
	if _, e = s.AuthorizeFile(ctx, cert, rec.ID, rec.CommandSHA256); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	if _, e = s.CompleteFile(ctx, cert, *c, fileResult(*c)); e != nil {
		t.Fatal("historical result lost", e)
	}
	altered := *c
	altered.AssignmentEpoch++
	if fileMatchesRuntime(altered, start) {
		t.Fatal("assignment epoch not bound")
	}
	altered = *c
	altered.MachineGeneration++
	if fileMatchesRuntime(altered, start) {
		t.Fatal("machine generation not bound")
	}
}
