//go:build integration

package machines

import (
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestfile"
	fs "github.com/shapehost/shapebox/internal/guestfilestream"
)

// Use the same writer and request key across two projects. A successful
// check in one project must never spend or renew the other project's ticket.
func TestScopedDownloadIsolationExpiryAndRelease(t *testing.T) {
	s, db, ctx, cert, a, b, p := ticketTwoProjects(t)
	input := FileTransferInput{Action: "get", Name: "result.bin", MaxBytes: fs.MaxFileBytes}
	for _, name := range []string{"../result.bin", "a/b", "/result.bin", "..", ".hidden", `a\b`, "%2e%2e", "x\x00y", strings.Repeat("x", 129)} {
		invalid := input
		invalid.Name = name
		if _, _, err := s.CreateFileTransfer(ctx, p, execProject, a.MachineID, "invalid", invalid); !errors.Is(err, ErrInvalid) {
			t.Fatal("unsafe basename admitted", err)
		}
	}
	for _, limit := range []int64{0, -1, fs.MaxFileBytes + 1} {
		invalid := input
		invalid.MaxBytes = limit
		if _, _, err := s.CreateFileTransfer(ctx, p, execProject, a.MachineID, "invalid", invalid); !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid download bound admitted", err)
		}
	}
	prepare := func(project, machine string) FileTransfer {
		t.Helper()
		r, replay, err := s.CreateFileTransfer(ctx, p, project, machine, "same-key", input)
		if err != nil || replay {
			t.Fatal("admission", err)
		}
		d, _, err := s.FileTransferDiscovery(ctx, p, project, machine, r.ID)
		if err != nil {
			t.Fatal(err)
		}
		hash, err := d.SHA256()
		if err != nil {
			t.Fatal(err)
		}
		r, err = s.CompleteFileTransferDiscovery(ctx, cert, fs.DiscoveryResult{Version: fs.Version, Discovery: d, RequestSHA256: hash, GuestBootID: "01234567-89ab-cdef-0123-456789abcdef", AgentEpoch: strings.Repeat("b", 32)})
		if err != nil || r.Command == nil {
			t.Fatal("discovery", err)
		}
		if _, _, err = s.AuthorizeFileTransfer(ctx, p, project, machine, r.ID, executiongrant.FileStreamPrepareScope, ""); err != nil {
			t.Fatal(err)
		}
		ch, err := r.Command.SHA256()
		if err != nil {
			t.Fatal(err)
		}
		desc := fs.Descriptor{Version: fs.Version, TransferID: r.ID, CommandSHA256: ch, Size: 4, ContentSHA256: guestfile.ContentHash([]byte("data"))}
		r, err = s.CompleteFileTransferStatus(ctx, cert, executiongrant.FileStreamPrepareScope, fs.Status{Command: *r.Command, State: "prepared", Descriptor: &desc})
		if err != nil || r.Phase != "prepared" || r.Descriptor == nil {
			t.Fatal("prepare", err)
		}
		return r
	}
	left := prepare(execProject, a.MachineID)
	right := prepare(ticketForeignProject, b.MachineID)
	issue := func(r FileTransfer) FileTransferTicket {
		t.Helper()
		ticket, err := s.IssueFileTransferTicket(ctx, p, r.Discovery.ProjectID, r.Discovery.MachineID, r.ID)
		if err != nil || ticket.ExpiresAt.After(r.ExpiresAt) || ticket.ExpiresAt.After(p.ExpiresAt) {
			t.Fatal("ticket deadline", err)
		}
		return ticket
	}
	original := issue(left)
	other := issue(right)
	if _, _, err := s.ConsumeFileTransferTicket(ctx, p, ticketForeignProject, b.MachineID, right.ID, original.Ticket); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("cross-project ticket", err)
	}
	if _, _, err := s.ConsumeFileTransferTicket(ctx, p, execProject, b.MachineID, left.ID, original.Ticket); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("substituted machine", err)
	}
	secondSession := terminalTestPrincipal(t, db, ctx, p.User.ID)
	if _, _, err := s.ConsumeFileTransferTicket(ctx, secondSession, execProject, a.MachineID, left.ID, original.Ticket); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("another session spent ticket", err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE file_transfers SET ticket_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, left.ID); err != nil {
		t.Fatal(err)
	}
	consume := func(ticket FileTransferTicket) (string, error) {
		_, attachment, err := s.ConsumeFileTransferTicket(ctx, p, execProject, a.MachineID, left.ID, ticket.Ticket)
		return attachment, err
	}
	if _, err := consume(original); !errors.Is(err, ErrTicketExpired) {
		t.Fatal("expired ticket", err)
	}
	retry := issue(left)
	attachment, err := consume(retry)
	if err != nil {
		t.Fatal(err)
	}
	read := func(id string) (executiongrant.Grant, error) {
		_, g, err := s.AuthorizeFileTransfer(ctx, p, execProject, a.MachineID, left.ID, executiongrant.FileStreamReadScope, id)
		return g, err
	}
	grant, err := read(attachment)
	if err != nil {
		t.Fatal(err)
	}
	valid := func(desc *fs.Descriptor) bool {
		return executiongrant.VerifyFileStreamFor(s.signer.PublicKey(), grant, executiongrant.FileStreamReadScope, *left.Command, desc, grant.Payload.IssuedAt) == nil
	}
	changed := *left.Descriptor
	changed.ContentSHA256 = guestfile.ContentHash([]byte("edit"))
	if !valid(left.Descriptor) || valid(&changed) || valid(right.Descriptor) {
		t.Fatal("read grant did not bind the exact download descriptor")
	}
	// Disconnect ends the attachment. Full replay needs a fresh ticket.
	if err = s.EndFileTransferAttachment(ctx, left.ID, attachment); err != nil {
		t.Fatal(err)
	}
	if _, err = read(attachment); !errors.Is(err, ErrStreamRevoked) {
		t.Fatal("detached stream renewed", err)
	}
	if _, err = consume(retry); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("consumed ticket reused", err)
	}
	next, err := consume(issue(left))
	if err != nil || next == attachment {
		t.Fatal("fresh attachment", err)
	}
	if err = s.EndFileTransferAttachment(ctx, left.ID, attachment); err != nil {
		t.Fatal(err)
	}
	if _, err = read(next); err != nil {
		t.Fatal("late disconnect ended replacement", err)
	}
	if _, err = db.ExecContext(ctx, `UPDATE project_memberships SET role='viewer' WHERE project_id=$1 AND user_id=$2`, execProject, p.User.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = read(next); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("demoted writer renewed", err)
	}
	if _, err = s.GetFileTransfer(ctx, p, execProject, a.MachineID, left.ID); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("viewer read transfer", err)
	}
	release, g, err := s.FileTransferCleanup(ctx)
	if err != nil || release.ID != left.ID || release.Phase != "releasing" {
		t.Fatal("release scope", err)
	}
	dh, err := left.Descriptor.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	status := fs.Status{Command: *left.Command, Descriptor: left.Descriptor, State: "released", Receipt: &fs.Receipt{Version: fs.Version, TransferID: left.ID, CommandSHA256: left.Descriptor.CommandSHA256, DescriptorSHA256: dh, State: "released", CompletedAt: g.Payload.IssuedAt}}
	for range 2 {
		if result, err := s.CompleteFileTransferStatus(ctx, cert, executiongrant.FileStreamReleaseScope, status); err != nil || result.Phase != "released" {
			t.Fatal("release replay", err)
		}
	}
	if _, _, err = s.FileTransferCleanup(ctx); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("unexpected cleanup target", err)
	}
	if _, _, err = s.ConsumeFileTransferTicket(ctx, p, ticketForeignProject, b.MachineID, right.ID, other.Ticket); err != nil {
		t.Fatal("unrelated project lost access", err)
	}
}
