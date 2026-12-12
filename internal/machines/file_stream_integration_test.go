//go:build integration

package machines

import (
	"database/sql"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	fs "github.com/shapehost/shapebox/internal/guestfilestream"
	"strings"
	"testing"
	"time"
)

func TestFileTransferAuthorityStageCommitAndRevocation(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	input := FileTransferInput{Action: "put", Name: "large.bin", Size: 1 << 20, ContentSHA256: strings.Repeat("a", 64)}
	r, replay, e := s.CreateFileTransfer(ctx, p, execProject, start.MachineID, "transfer", input)
	if e != nil || replay {
		t.Fatal(e)
	}
	same, replay, e := s.CreateFileTransfer(ctx, p, execProject, start.MachineID, "transfer", input)
	if e != nil || !replay || same.Discovery != r.Discovery {
		t.Fatal("replay", e)
	}
	changed := input
	changed.Size++
	if _, _, e = s.CreateFileTransfer(ctx, p, execProject, start.MachineID, "transfer", changed); !errors.Is(e, ErrConflict) {
		t.Fatal("changed request", e)
	}
	viewer := terminalTestPrincipal(t, db, ctx, "viewer")
	if _, _, e = s.CreateFileTransfer(ctx, viewer, execProject, start.MachineID, "viewer", input); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("viewer write", e)
	}
	d, g, e := s.FileTransferDiscovery(ctx, p, execProject, start.MachineID, r.ID)
	if e != nil || executiongrant.VerifyFileStreamDiscovery(s.signer.PublicKey(), g, d, g.Payload.IssuedAt) != nil {
		t.Fatal("discovery", e)
	}
	hash, _ := d.SHA256()
	proof := fs.DiscoveryResult{Version: 2, Discovery: d, RequestSHA256: hash, GuestBootID: "01234567-89ab-cdef-0123-456789abcdef", AgentEpoch: strings.Repeat("b", 32)}
	r, e = s.CompleteFileTransferDiscovery(ctx, cert, proof)
	if e != nil {
		t.Fatal(e)
	}
	c := *r.Command
	hash, _ = c.SHA256()
	descriptor := fs.Descriptor{Version: 2, TransferID: r.ID, CommandSHA256: hash, Size: c.Size, ContentSHA256: c.ContentSHA256}
	if _, _, e = s.AuthorizeFileTransfer(ctx, p, execProject, start.MachineID, r.ID, executiongrant.FileStreamCommitScope, ""); !errors.Is(e, ErrConflict) {
		t.Fatal("early commit", e)
	}
	if _, _, e = s.AuthorizeFileTransfer(ctx, p, execProject, start.MachineID, r.ID, executiongrant.FileStreamPrepareScope, ""); e != nil {
		t.Fatal(e)
	}
	status := fs.Status{Command: c, State: "reserved", Descriptor: &descriptor}
	r, e = s.CompleteFileTransferStatus(ctx, cert, executiongrant.FileStreamPrepareScope, status)
	if e != nil || r.Phase != "allocated" {
		t.Fatal("expected descriptor claimed stage", e, r.Phase)
	}
	ticket, e := s.IssueFileTransferTicket(ctx, p, execProject, start.MachineID, r.ID)
	if e != nil {
		t.Fatal(e)
	}
	_, attachment, e := s.ConsumeFileTransferTicket(ctx, p, execProject, start.MachineID, r.ID, ticket.Ticket)
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.ConsumeFileTransferTicket(ctx, p, execProject, start.MachineID, r.ID, ticket.Ticket); !errors.Is(e, ErrConflict) {
		t.Fatal("ticket replay", e)
	}
	_, g, e = s.AuthorizeFileTransfer(ctx, p, execProject, start.MachineID, r.ID, executiongrant.FileStreamWriteScope, attachment)
	if e != nil || executiongrant.VerifyFileStreamFor(s.signer.PublicKey(), g, executiongrant.FileStreamWriteScope, c, &descriptor, g.Payload.IssuedAt) != nil {
		t.Fatal("write", e)
	}
	status.State = "prepared"
	r, e = s.CompleteFileTransferStatus(ctx, cert, executiongrant.FileStreamWriteScope, status)
	if e != nil || r.Phase != "prepared" {
		t.Fatal("stage", e)
	}
	_, g, e = s.AuthorizeFileTransfer(ctx, p, execProject, start.MachineID, r.ID, executiongrant.FileStreamCommitScope, "")
	if e != nil {
		t.Fatal(e)
	}
	dh, _ := descriptor.SHA256()
	// BRW-83: a commit may end released only with a typed publish failure.
	plain := status
	plain.State = "released"
	plain.Receipt = &fs.Receipt{Version: 2, TransferID: r.ID, CommandSHA256: hash, DescriptorSHA256: dh, State: "released", CompletedAt: g.Payload.IssuedAt}
	if _, e = s.CompleteFileTransferStatus(ctx, cert, executiongrant.FileStreamCommitScope, plain); !errors.Is(e, ErrConflict) {
		t.Fatal("commit released without a failure", e)
	}
	status.State = "committed"
	status.Receipt = &fs.Receipt{Version: 2, TransferID: r.ID, CommandSHA256: hash, DescriptorSHA256: dh, State: "committed", CompletedAt: g.Payload.IssuedAt}
	r, e = s.CompleteFileTransferStatus(ctx, cert, executiongrant.FileStreamCommitScope, status)
	if e != nil || r.Phase != "committed" {
		t.Fatal("commit", e)
	}
	if _, e = s.CompleteFileTransferStatus(ctx, cert, executiongrant.FileStreamCommitScope, status); e != nil {
		t.Fatal("receipt replay", e)
	}
	bad := *status.Receipt
	bad.CompletedAt = bad.CompletedAt.Add(time.Second)
	different := status
	different.Receipt = &bad
	if _, e = s.CompleteFileTransferStatus(ctx, cert, executiongrant.FileStreamCommitScope, different); !errors.Is(e, ErrConflict) {
		t.Fatal("receipt changed", e)
	}
	closed, e := s.ReleaseFileTransfer(ctx, p, execProject, start.MachineID, r.ID)
	if e != nil || closed.Phase != "committed" {
		t.Fatal("explicit release regressed committed", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE auth_sessions SET revoked_at=clock_timestamp() WHERE id=$1`, p.SessionID); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.AuthorizeFileTransfer(ctx, p, execProject, start.MachineID, r.ID, executiongrant.FileStreamCommitScope, ""); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("revoked fresh work", e)
	}
	if _, _, e = s.FileTransferCleanup(ctx); !errors.Is(e, sql.ErrNoRows) {
		t.Fatal("committed reacquired cleanup hold", e)
	}

}
func TestFileTransferUnstartedCancelAndStaleDiscovery(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	input := FileTransferInput{Action: "get", Name: "large.bin", MaxBytes: fs.MaxFileBytes}
	r, _, e := s.CreateFileTransfer(ctx, p, execProject, start.MachineID, "unstarted", input)
	if e != nil {
		t.Fatal(e)
	}
	d, _, e := s.FileTransferDiscovery(ctx, p, execProject, start.MachineID, r.ID)
	if e != nil {
		t.Fatal(e)
	}
	r, e = s.ReleaseFileTransfer(ctx, p, execProject, start.MachineID, r.ID)
	if e != nil || r.Phase != "canceled" || r.Command != nil || r.Receipt != nil {
		t.Fatal("unstarted", e, r)
	}
	hash, _ := d.SHA256()
	proof := fs.DiscoveryResult{Version: 2, Discovery: d, RequestSHA256: hash, GuestBootID: "01234567-89ab-cdef-0123-456789abcdef", AgentEpoch: strings.Repeat("a", 32)}
	if _, e = s.CompleteFileTransferDiscovery(ctx, cert, proof); !errors.Is(e, ErrConflict) {
		t.Fatal("canceled discovery revived", e)
	}
	if _, _, e = s.CreateFileTransfer(ctx, p, execProject, start.MachineID, "next", input); e != nil {
		t.Fatal("canceled slot not freed", e)
	}
}

func TestFileTransferRevokedUncommittedSystemCleanup(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	r, _, e := s.CreateFileTransfer(ctx, p, execProject, start.MachineID, "cleanup", FileTransferInput{Action: "put", Name: "cancel.bin", ContentSHA256: strings.Repeat("a", 64)})
	if e != nil {
		t.Fatal(e)
	}
	d, _, e := s.FileTransferDiscovery(ctx, p, execProject, start.MachineID, r.ID)
	if e != nil {
		t.Fatal(e)
	}
	h, _ := d.SHA256()
	r, e = s.CompleteFileTransferDiscovery(ctx, cert, fs.DiscoveryResult{Version: 2, Discovery: d, RequestSHA256: h, GuestBootID: "01234567-89ab-cdef-0123-456789abcdef", AgentEpoch: strings.Repeat("a", 32)})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE auth_sessions SET revoked_at=clock_timestamp() WHERE id=$1`, p.SessionID); e != nil {
		t.Fatal(e)
	}
	cleanup, g, e := s.FileTransferCleanup(ctx)
	if e != nil || cleanup.ID != r.ID || cleanup.Phase != "releasing" {
		t.Fatal(e)
	}
	c := *r.Command
	if executiongrant.VerifyFileStreamFor(s.signer.PublicKey(), g, executiongrant.FileStreamReleaseScope, c, nil, g.Payload.IssuedAt) != nil {
		t.Fatal("cleanup grant")
	}
	// Retirement can end a dispatched transfer before its release receipt.
	if _, e = db.ExecContext(ctx, `UPDATE file_transfers SET ended_at=clock_timestamp() WHERE id=$1`, r.ID); e != nil {
		t.Fatal(e)
	}
	for range 2 {
		if _, _, e = s.FileTransferCleanup(ctx); !errors.Is(e, sql.ErrNoRows) {
			t.Fatalf("ended transfer selected: %v", e)
		}
	}
	if _, e = db.ExecContext(ctx, `UPDATE file_transfers SET ended_at=NULL WHERE id=$1`, r.ID); e != nil {
		t.Fatal(e)
	}
	h, _ = c.SHA256()
	receipt := fs.Receipt{Version: 2, TransferID: r.ID, CommandSHA256: h, State: "released", CompletedAt: g.Payload.IssuedAt}
	r, e = s.CompleteFileTransferStatus(ctx, cert, executiongrant.FileStreamReleaseScope, fs.Status{Command: c, State: "released", Receipt: &receipt})
	if e != nil || r.Phase != "released" {
		t.Fatal(e)
	}
}

func TestFileTransferReleaseReplacesExpectedDescriptor(t *testing.T) {
	for _, prepared := range []bool{false, true} {
		t.Run(map[bool]string{false: "reserved_or_partial", true: "verified_stage"}[prepared], func(t *testing.T) {
			s, db, ctx, cert, start, _ := execStoreFixture(t)
			p := terminalTestPrincipal(t, db, ctx, "operator")
			input := FileTransferInput{Action: "put", Name: "release.bin", Size: 1 << 20, ContentSHA256: strings.Repeat("a", 64)}
			r, _, err := s.CreateFileTransfer(ctx, p, execProject, start.MachineID, "release-descriptor", input)
			if err != nil {
				t.Fatal(err)
			}
			d, _, err := s.FileTransferDiscovery(ctx, p, execProject, start.MachineID, r.ID)
			if err != nil {
				t.Fatal(err)
			}
			dh, _ := d.SHA256()
			r, err = s.CompleteFileTransferDiscovery(ctx, cert, fs.DiscoveryResult{Version: 2, Discovery: d, RequestSHA256: dh, GuestBootID: "01234567-89ab-cdef-0123-456789abcdef", AgentEpoch: strings.Repeat("a", 32)})
			if err != nil {
				t.Fatal(err)
			}
			c := *r.Command
			ch, _ := c.SHA256()
			expected := fs.Descriptor{Version: 2, TransferID: r.ID, CommandSHA256: ch, Size: c.Size, ContentSHA256: c.ContentSHA256}
			if _, _, err = s.AuthorizeFileTransfer(ctx, p, execProject, start.MachineID, r.ID, executiongrant.FileStreamPrepareScope, ""); err != nil {
				t.Fatal(err)
			}
			r, err = s.CompleteFileTransferStatus(ctx, cert, executiongrant.FileStreamPrepareScope, fs.Status{Command: c, State: "reserved", Descriptor: &expected})
			if err != nil || r.Descriptor == nil {
				t.Fatal("expected descriptor not stored", err)
			}
			var actual *fs.Descriptor
			if prepared {
				// A lookup of the exact verified guest stage can recover a lost write ACK.
				if _, _, err = s.AuthorizeFileTransfer(ctx, p, execProject, start.MachineID, r.ID, executiongrant.FileStreamLookupScope, ""); err != nil {
					t.Fatal(err)
				}
				r, err = s.CompleteFileTransferStatus(ctx, cert, executiongrant.FileStreamLookupScope, fs.Status{Command: c, State: "prepared", Descriptor: &expected})
				if err != nil {
					t.Fatal(err)
				}
				actual = &expected
			}
			r, err = s.ReleaseFileTransfer(ctx, p, execProject, start.MachineID, r.ID)
			if err != nil || r.Phase != "releasing" || r.Descriptor == nil {
				t.Fatal("intent changed descriptor or released hold", err)
			}
			_, g, err := s.AuthorizeFileTransfer(ctx, p, execProject, start.MachineID, r.ID, executiongrant.FileStreamReleaseScope, "")
			if err != nil {
				t.Fatal(err)
			}
			receipt := fs.Receipt{Version: 2, TransferID: r.ID, CommandSHA256: ch, State: "released", CompletedAt: g.Payload.IssuedAt}
			if actual != nil {
				receipt.DescriptorSHA256, _ = actual.SHA256()
			}
			status := fs.Status{Command: c, State: "released", Descriptor: actual, Receipt: &receipt}
			for i := 0; i < 2; i++ {
				r, err = s.CompleteFileTransferStatus(ctx, cert, executiongrant.FileStreamReleaseScope, status)
				if err != nil || r.Phase != "released" || r.Receipt == nil || *r.Receipt != receipt {
					t.Fatal("release/replay", err)
				}
				if (r.Descriptor == nil) != (actual == nil) {
					t.Fatal("expected descriptor survived unverified release")
				}
				if actual != nil && *r.Descriptor != *actual {
					t.Fatal("verified descriptor lost")
				}
				if *r.Command != c {
					t.Fatal("declared input identity changed")
				}
			}
			saved, err := s.GetFileTransfer(ctx, p, execProject, start.MachineID, r.ID)
			if err != nil || (saved.Descriptor == nil) != (actual == nil) {
				t.Fatal("persisted descriptor differs", err)
			}
			if _, _, err = s.CreateFileTransfer(ctx, p, execProject, start.MachineID, "after-release", input); err != nil {
				t.Fatal("released hold not freed", err)
			}
		})
	}
}
