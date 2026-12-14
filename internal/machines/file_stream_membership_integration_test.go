//go:build integration

package machines

import (
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/executiongrant"
	fs "github.com/shapehost/shapebox/internal/guestfilestream"
)

// The write was authorized before the membership change. Its delayed
// completion must not undo the release or restore commit authority.
func TestFileTransferMembershipLossDuringUpload(t *testing.T) {
	for name, change := range map[string]string{
		"removed": `DELETE FROM project_memberships WHERE project_id=$1 AND user_id=$2`,
		"demoted": `UPDATE project_memberships SET role='viewer' WHERE project_id=$1 AND user_id=$2`,
	} {
		t.Run(name, func(t *testing.T) {
			s, db, ctx, cert, start, _ := execStoreFixture(t)
			p := terminalTestPrincipal(t, db, ctx, "operator")
			machine := start.MachineID
			var id, token string
			for _, kind := range adversarialTicketKinds(cert) {
				if kind.name == "file" {
					id, token = kind.issue(t, s, ctx, p, execProject, machine, "upload")
					break
				}
			}
			transfer, attachment, err := s.ConsumeFileTransferTicket(ctx, p, execProject, machine, id, token)
			if err != nil {
				t.Fatal(err)
			}
			c := *transfer.Command
			if _, _, err = s.AuthorizeFileTransfer(ctx, p, execProject, machine, id, executiongrant.FileStreamWriteScope, attachment); err != nil {
				t.Fatal(err)
			}
			if _, err = db.ExecContext(ctx, change, execProject, p.User.ID); err != nil {
				t.Fatal(err)
			}
			if _, _, err = s.AuthorizeFileTransfer(ctx, p, execProject, machine, id, executiongrant.FileStreamWriteScope, attachment); !errors.Is(err, ErrUnauthorized) {
				t.Fatal("renewed upload", err)
			}
			if _, err = s.IssueFileTransferTicket(ctx, p, execProject, machine, id); !errors.Is(err, ErrUnauthorized) {
				t.Fatal("new ticket", err)
			}
			cleanup, g, err := s.FileTransferCleanup(ctx)
			if err != nil || cleanup.ID != id || cleanup.Phase != "releasing" || executiongrant.VerifyFileStreamFor(s.signer.PublicKey(), g, executiongrant.FileStreamReleaseScope, c, nil, g.Payload.IssuedAt) != nil {
				t.Fatal("missing system release", err)
			}
			late := fs.Status{Command: c, State: "prepared", Descriptor: transfer.Descriptor}
			if r, err := s.CompleteFileTransferStatus(ctx, cert, executiongrant.FileStreamWriteScope, late); err != nil || r.Phase != "releasing" {
				t.Fatal("delayed stage changed release", err, r.Phase)
			}
			if _, _, err = s.AuthorizeFileTransfer(ctx, p, execProject, machine, id, executiongrant.FileStreamCommitScope, ""); !errors.Is(err, ErrUnauthorized) {
				t.Fatal("commit after membership loss", err)
			}
			ch, _ := c.SHA256()
			dh, _ := transfer.Descriptor.SHA256()
			released := fs.Status{Command: c, State: "released", Descriptor: transfer.Descriptor, Receipt: &fs.Receipt{Version: fs.Version, TransferID: id, CommandSHA256: ch, DescriptorSHA256: dh, State: "released", CompletedAt: g.Payload.IssuedAt}}
			for range 2 {
				if r, err := s.CompleteFileTransferStatus(ctx, cert, executiongrant.FileStreamReleaseScope, released); err != nil || r.Phase != "released" || r.Receipt == nil || *r.Receipt != *released.Receipt {
					t.Fatal("release or exact replay", err)
				}
			}
			if _, err = s.CompleteFileTransferStatus(ctx, cert, executiongrant.FileStreamWriteScope, late); !errors.Is(err, ErrConflict) {
				t.Fatal("released transfer revived", err)
			}
			if _, _, err = s.FileTransferCleanup(ctx); !errors.Is(err, sql.ErrNoRows) {
				t.Fatal("release retained cleanup hold", err)
			}
		})
	}
}

// A delayed stream receipt is evidence of a prior read. Re-adding the
// operator while cleanup is pending must not reopen that download or
// let its old request key create another transfer after retention.
func TestFileTransferDownloadRegrantAndRetention(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	machine := start.MachineID
	in := FileTransferInput{Action: "get", Name: "download.bin", MaxBytes: 1 << 20}
	create := func(key string) (FileTransfer, bool, error) {
		return s.CreateFileTransfer(ctx, p, execProject, machine, key, in)
	}
	r, _, err := create("download")
	if err != nil {
		t.Fatal(err)
	}
	id := r.ID
	d, _, err := s.FileTransferDiscovery(ctx, p, execProject, machine, id)
	if err != nil {
		t.Fatal(err)
	}
	hash, _ := d.SHA256()
	r, err = s.CompleteFileTransferDiscovery(ctx, cert, fs.DiscoveryResult{Version: fs.Version, Discovery: d, RequestSHA256: hash, GuestBootID: "01234567-89ab-cdef-0123-456789abcdef", AgentEpoch: strings.Repeat("a", 32)})
	if err != nil || r.Command == nil {
		t.Fatal("discovery", err)
	}
	c := *r.Command
	hash, _ = c.SHA256()
	descriptor := fs.Descriptor{Version: fs.Version, TransferID: id, CommandSHA256: hash, Size: 1 << 16, ContentSHA256: strings.Repeat("b", 64)}
	if _, _, err = s.AuthorizeFileTransfer(ctx, p, execProject, machine, id, executiongrant.FileStreamPrepareScope, ""); err != nil {
		t.Fatal(err)
	}
	if _, err = s.CompleteFileTransferStatus(ctx, cert, executiongrant.FileStreamPrepareScope, fs.Status{Command: c, State: "prepared", Descriptor: &descriptor}); err != nil {
		t.Fatal(err)
	}
	ticket, err := s.IssueFileTransferTicket(ctx, p, execProject, machine, id)
	if err != nil {
		t.Fatal(err)
	}
	_, attachment, err := s.ConsumeFileTransferTicket(ctx, p, execProject, machine, id, ticket.Ticket)
	if err != nil {
		t.Fatal(err)
	}
	read := func() (executiongrant.Grant, error) {
		_, grant, err := s.AuthorizeFileTransfer(ctx, p, execProject, machine, id, executiongrant.FileStreamReadScope, attachment)
		return grant, err
	}
	before, err := read()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, `DELETE FROM project_memberships WHERE project_id=$1 AND user_id=$2`, execProject, p.User.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = read(); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("read after removal", err)
	}
	cleanup, _, err := s.FileTransferCleanup(ctx)
	if err != nil || cleanup.ID != id || cleanup.Phase != "releasing" {
		t.Fatal("release pending", err)
	}
	var pending bool
	err = db.QueryRowContext(ctx, `SELECT ticket_hash IS NULL AND attachment_expires_at IS NULL AND ended_at IS NULL FROM file_transfers WHERE id=$1`, id).Scan(&pending)
	if err != nil || !pending {
		t.Fatal("cleanup failed to detach or ended the record early", err)
	}
	if _, err = db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,$2,'operator')`, execProject, p.User.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = read(); !errors.Is(err, ErrStreamEnded) {
		t.Fatal("old attachment after regrant", err)
	}
	if _, err = s.IssueFileTransferTicket(ctx, p, execProject, machine, id); !errors.Is(err, ErrStreamEnded) {
		t.Fatal("new download after regrant", err)
	}
	if _, _, err = create("next"); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatal("released slot before receipt", err)
	}
	dh, _ := descriptor.SHA256()
	late := fs.Status{Command: c, State: "streamed", Descriptor: &descriptor, Receipt: &fs.Receipt{Version: fs.Version, TransferID: id, CommandSHA256: hash, DescriptorSHA256: dh, State: "streamed", CompletedAt: before.Payload.IssuedAt}}
	r, err = s.CompleteFileTransferStatus(ctx, cert, executiongrant.FileStreamReadScope, late)
	if err != nil || r.Phase != "releasing" || r.Receipt != nil {
		t.Fatal("late stream changed pending release", err)
	}
	prune := func(want int) {
		t.Helper()
		report, err := s.RetainSessionRecords(ctx, 1)
		if err != nil || report.Pruned["file_transfer"] != want {
			t.Fatal("retention", report, err)
		}
	}
	prune(0)
	cleanup, g, err := s.FileTransferCleanup(ctx)
	if err != nil || cleanup.ID != id || executiongrant.VerifyFileStreamFor(s.signer.PublicKey(), g, executiongrant.FileStreamReleaseScope, c, nil, g.Payload.IssuedAt) != nil {
		t.Fatal("lost release retry", err)
	}
	released := fs.Status{Command: c, State: "released", Descriptor: &descriptor, Receipt: &fs.Receipt{Version: fs.Version, TransferID: id, CommandSHA256: hash, DescriptorSHA256: dh, State: "released", CompletedAt: g.Payload.IssuedAt}}
	for range 2 {
		r, err = s.CompleteFileTransferStatus(ctx, cert, executiongrant.FileStreamReleaseScope, released)
		if err != nil || r.Phase != "released" || r.Receipt == nil || *r.Receipt != *released.Receipt {
			t.Fatal("release replay", err)
		}
	}
	if _, err = s.CompleteFileTransferStatus(ctx, cert, executiongrant.FileStreamReadScope, late); !errors.Is(err, ErrConflict) {
		t.Fatal("old stream after release", err)
	}
	if got, replayed, err := create("download"); err != nil || !replayed || got.ID != id || got.Phase != "released" {
		t.Fatal("original replay", err)
	}
	next, _, err := create("next")
	if err != nil || next.ID == id {
		t.Fatal("successor", err)
	}
	prune(0)
	if _, err = db.ExecContext(ctx, `UPDATE file_transfers SET ended_at=clock_timestamp()-interval '31 days' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	prune(1)
	prune(0)
	if _, _, err = create("download"); !errors.Is(err, ErrConflict) {
		t.Fatal("pruned request recreated", err)
	}
	if _, err = s.CompleteFileTransferStatus(ctx, cert, executiongrant.FileStreamReleaseScope, released); !errors.Is(err, ErrConflict) {
		t.Fatal("receipt after prune", err)
	}
	if got, replayed, err := create("next"); err != nil || !replayed || got.ID != next.ID || got.Phase != "pending_discovery" {
		t.Fatal("successor changed", err)
	}
	var kept bool
	err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM session_record_tombstones WHERE id=$1 AND surface='file_transfer' AND user_id=$2 AND machine_id=$3 AND project_id=$4 AND request_key_sha256=sha256(convert_to('download','UTF8'))) AND NOT EXISTS(SELECT 1 FROM file_transfers WHERE id=$1)`, id, p.User.ID, machine, execProject).Scan(&kept)
	if err != nil || !kept {
		t.Fatal("missing tombstone or retained body", err)
	}
}
