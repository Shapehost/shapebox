//go:build integration

package machines

import (
	"database/sql"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/executiongrant"
	fs "github.com/shapehost/shapebox/internal/guestfilestream"
)

func TestFileTransferCreateCommitConfirmation(t *testing.T) {
	s, db, ctx, _, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	input := FileTransferInput{Action: "get", Name: "sample.bin", MaxBytes: 128}
	var id string
	r := snapshotCommitSequence(t, ctx, s, func(store *Store) (FileTransfer, bool, error) {
		return store.CreateFileTransfer(ctx, p, execProject, start.MachineID, "create", input)
	}, func(committed bool) {
		var rows, live int
		var stored string
		err := db.QueryRowContext(ctx, `SELECT count(*), count(*) FILTER (WHERE `+transferLive+`), COALESCE(min(id),'') FROM file_transfers WHERE machine_id=$1`, start.MachineID).Scan(&rows, &live, &stored)
		want := 0
		if committed {
			want = 1
			if id == "" {
				id = stored
			}
		}
		if err != nil || rows != want || live != want || stored != id {
			t.Fatal("transfer admission", rows, live, err)
		}
	})
	if r.ID != id || r.Input != input {
		t.Fatal("changed replay")
	}
	for _, commit := range []bool{false, true, true} {
		fault := unconfirmedRelease(t, ctx, s, commit)
		got, err := fault.ReleaseFileTransfer(ctx, p, execProject, start.MachineID, id)
		if !errors.Is(err, errReleaseCommit) || got != (FileTransfer{}) {
			t.Fatal("unconfirmed cancel", err)
		}
	}
	got, err := s.ReleaseFileTransfer(ctx, p, execProject, start.MachineID, id)
	if err != nil || got.Phase != "canceled" {
		t.Fatal("confirmed cancel", err)
	}
}

func TestFileTransferLifecycleCommitConfirmation(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	machine := start.MachineID
	input := FileTransferInput{Action: "put", Name: "sample.bin", Size: 128, ContentSHA256: strings.Repeat("a", 64)}
	r, _, err := s.CreateFileTransfer(ctx, p, execProject, machine, "upload", input)
	if err != nil {
		t.Fatal(err)
	}
	id := r.ID
	// Continue through every step after a visible result so a regression
	// lists each affected operation without printing grants or ticket values.
	check := func(step string, err error, results ...any) {
		t.Helper()
		if !errors.Is(err, errReleaseCommit) {
			t.Fatalf("%s: %v", step, err)
		}
		for _, v := range results {
			if !reflect.ValueOf(v).IsZero() {
				t.Errorf("%s returned unconfirmed %T", step, v)
			}
		}
	}
	rollback := unconfirmedRelease(t, ctx, s, false)
	lost := unconfirmedRelease(t, ctx, s, true)
	for _, fault := range []*Store{rollback, lost} {
		got, err := fault.GetFileTransfer(ctx, p, execProject, machine, id)
		check("get", err, got)
		d, g, err := fault.FileTransferDiscovery(ctx, p, execProject, machine, id)
		check("discovery", err, d, g)
	}
	d, _, err := s.FileTransferDiscovery(ctx, p, execProject, machine, id)
	if err != nil {
		t.Fatal(err)
	}
	hash, _ := d.SHA256()
	proof := fs.DiscoveryResult{Version: 2, Discovery: d, RequestSHA256: hash, GuestBootID: "01234567-89ab-cdef-0123-456789abcdef", AgentEpoch: strings.Repeat("b", 32)}
	for _, fault := range []*Store{rollback, lost, lost} {
		got, err := fault.CompleteFileTransferDiscovery(ctx, cert, proof)
		check("complete discovery", err, got)
	}
	ready, err := s.CompleteFileTransferDiscovery(ctx, cert, proof)
	if err != nil || ready.Command == nil {
		t.Fatal("ready", err)
	}
	c := *ready.Command
	hash, _ = c.SHA256()
	descriptor := fs.Descriptor{Version: 2, TransferID: id, CommandSHA256: hash, Size: c.Size, ContentSHA256: c.ContentSHA256}
	const prepare = executiongrant.FileStreamPrepareScope
	for _, fault := range []*Store{rollback, lost} {
		got, g, err := fault.AuthorizeFileTransfer(ctx, p, execProject, machine, id, prepare, "")
		check("prepare", err, got, g)
	}
	reserved := fs.Status{Command: c, State: "reserved", Descriptor: &descriptor}
	for _, fault := range []*Store{rollback, lost} {
		got, err := fault.CompleteFileTransferStatus(ctx, cert, prepare, reserved)
		check("reserved", err, got)
		if fault == rollback {
			ticket, err := s.IssueFileTransferTicket(ctx, p, execProject, machine, id)
			if !errors.Is(err, ErrConflict) || ticket != (FileTransferTicket{}) {
				t.Fatal("rolled back reservation", err)
			}
		}
	}
	for _, fault := range []*Store{rollback, lost} {
		ticket, err := fault.IssueFileTransferTicket(ctx, p, execProject, machine, id)
		check("issue", err, ticket)
	}
	ticket, err := s.IssueFileTransferTicket(ctx, p, execProject, machine, id)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []*Store{rollback, lost} {
		got, a, err := fault.ConsumeFileTransferTicket(ctx, p, execProject, machine, id, ticket.Ticket)
		check("consume", err, got, a)
	}
	got, a, err := s.ConsumeFileTransferTicket(ctx, p, execProject, machine, id, ticket.Ticket)
	if !errors.Is(err, ErrUnauthorized) || got != (FileTransfer{}) || a != "" {
		t.Fatal("unsent attachment retained or consumed ticket reused", err)
	}
	var stale string
	if err := db.QueryRowContext(ctx, `SELECT attachment_id FROM file_transfers WHERE id=$1 AND attachment_expires_at IS NULL AND ticket_hash IS NULL`, id).Scan(&stale); err != nil || stale == "" {
		t.Fatal("unsent attachment cleanup", err)
	}
	next, err := s.IssueFileTransferTicket(ctx, p, execProject, machine, id)
	if err != nil {
		t.Fatal("replacement ticket", err)
	}
	_, active, err := s.ConsumeFileTransferTicket(ctx, p, execProject, machine, id, next.Ticket)
	if err != nil || active == "" || active == stale {
		t.Fatal("replacement attachment", err)
	}
	if err := s.EndFileTransferAttachment(ctx, id, stale); err != nil {
		t.Fatal(err)
	}
	blocked, err := s.IssueFileTransferTicket(ctx, p, execProject, machine, id)
	if !errors.Is(err, ErrConflict) || blocked != (FileTransferTicket{}) {
		t.Error("ticket while attached", err)
	}
	for _, fault := range []*Store{rollback, lost} {
		got, err := fault.ReleaseFileTransfer(ctx, p, execProject, machine, id)
		check("release", err, got)
	}
	for _, fault := range []*Store{rollback, lost} {
		got, g, err := fault.FileTransferCleanup(ctx)
		check("cleanup", err, got, g)
	}
	cleanup, g, err := s.FileTransferCleanup(ctx)
	if err != nil || cleanup.ID != id || cleanup.Phase != "releasing" {
		t.Fatal("cleanup", err)
	}
	receipt := fs.Receipt{Version: 2, TransferID: id, CommandSHA256: hash, State: "released", CompletedAt: g.Payload.IssuedAt}
	released := fs.Status{Command: c, State: "released", Receipt: &receipt}
	var ended sql.NullTime
	for _, store := range []*Store{rollback, lost, lost, s} {
		got, err := store.CompleteFileTransferStatus(ctx, cert, executiongrant.FileStreamReleaseScope, released)
		if store != s {
			check("released", err, got)
		} else if err != nil || got.Receipt == nil || *got.Receipt != receipt || got.Phase != "released" {
			t.Fatal("receipt retry", err)
		}
		var at sql.NullTime
		var live, cleared bool
		var scopes int
		err = db.QueryRowContext(ctx, `SELECT ended_at,`+transferLive+`,ticket_hash IS NULL AND attachment_expires_at IS NULL,cardinality(authorized_ops) FROM file_transfers WHERE id=$1`, id).Scan(&at, &live, &cleared, &scopes)
		if err != nil || live != (store == rollback) || at.Valid == live || !cleared || scopes != 2 || ended.Valid && !at.Time.Equal(ended.Time) {
			t.Fatal("release retention", at, live, cleared, scopes, err)
		}
		ended = at
	}
	if _, _, err = s.FileTransferCleanup(ctx); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("cleanup reclaimed released transfer", err)
	}
	if _, _, err = s.CreateFileTransfer(ctx, p, execProject, machine, "next", input); err != nil {
		t.Fatal("machine slot stayed held", err)
	}
}
