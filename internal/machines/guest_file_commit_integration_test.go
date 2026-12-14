//go:build integration

package machines

import (
	"errors"
	"reflect"
	"testing"
)

func TestFileAdmissionCommitConfirmation(t *testing.T) {
	s, db, ctx, _, start, _ := execStoreFixture(t)
	rec := snapshotCommitSequence(t, ctx, s, func(store *Store) (FileRecord, bool, error) {
		return store.AdmitFile(ctx, "operator", execProject, start.MachineID, "upload", fileInput())
	}, func(committed bool) {
		var rows, pending int
		err := db.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER(WHERE completion IS NULL AND command_private IS NOT NULL) FROM machine_files WHERE start_operation_id=$1`, start.OperationID).Scan(&rows, &pending)
		want := 0
		if committed {
			want = 1
		}
		if err != nil || rows != want || pending != want {
			t.Fatal("pending file", rows, pending, err)
		}
	})
	if rec.Status != "pending" || rec.ID == "" {
		t.Fatal("admission retry")
	}
	if _, _, err := s.AdmitExec(ctx, "operator", execProject, start.MachineID, "exec", execInput()); !errors.Is(err, ErrConflict) {
		t.Fatal("pending slot lost", err)
	}
}

func TestFileDeliveryCommitConfirmation(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	rec, _, err := s.AdmitFile(ctx, "operator", execProject, start.MachineID, "upload", fileInput())
	if err != nil {
		t.Fatal(err)
	}
	for _, commit := range []bool{false, true} {
		for _, skip := range []int64{0, 1} {
			cmd, err := unconfirmedAfter(t, ctx, s, commit, skip).NextFile(ctx, cert)
			if !errors.Is(err, errReleaseCommit) || cmd != nil {
				t.Fatal("unconfirmed command", skip, err)
			}
		}
		grant, err := unconfirmedRelease(t, ctx, s, commit).AuthorizeFile(ctx, cert, rec.ID, rec.CommandSHA256)
		if !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(grant).IsZero() {
			t.Error("unconfirmed grant", err)
		}
	}
	cmd, err := s.NextFile(ctx, cert)
	if err != nil || cmd == nil || cmd.FileID != rec.ID {
		t.Fatal("delivery retry", err)
	}
	if _, err := s.AuthorizeFile(ctx, cert, rec.ID, rec.CommandSHA256); err != nil {
		t.Fatal(err)
	}
	result := fileResult(*cmd)
	var stored string
	for _, commit := range []bool{false, true, true} {
		got, err := unconfirmedRelease(t, ctx, s, commit).CompleteFile(ctx, cert, *cmd, result)
		if !errors.Is(err, errReleaseCommit) || got != (FileCompletion{}) {
			t.Error("unconfirmed receipt", err)
		}
		var raw string
		var private bool
		err = db.QueryRowContext(ctx, `SELECT COALESCE(completion::text,''), result_private IS NOT NULL FROM machine_files WHERE id=$1`, rec.ID).Scan(&raw, &private)
		if err != nil || private != commit || (raw != "") != commit || stored != "" && stored != raw {
			t.Fatal("stored receipt changed", err)
		}
		stored = raw
	}
	receipt, err := s.CompleteFile(ctx, cert, *cmd, result)
	if err != nil || receipt.FileID != rec.ID || receipt.CommandSHA256 != rec.CommandSHA256 || receipt.ResultSHA256 == "" {
		t.Fatal("receipt retry", err)
	}
	for _, commit := range []bool{false, true} {
		fault := unconfirmedRelease(t, ctx, s, commit)
		got, err := fault.GetFile(ctx, "operator", execProject, start.MachineID, rec.ID)
		if !errors.Is(err, errReleaseCommit) || got != (FileRecord{}) {
			t.Error("unconfirmed read", err)
		}
		got, replay, err := fault.AdmitFile(ctx, "operator", execProject, start.MachineID, "upload", fileInput())
		if !errors.Is(err, errReleaseCommit) || got != (FileRecord{}) || replay {
			t.Error("unconfirmed completed replay", err)
		}
	}
	got, replay, err := s.AdmitFile(ctx, "operator", execProject, start.MachineID, "upload", fileInput())
	if err != nil || !replay || got.ID != rec.ID || !reflect.DeepEqual(got.Result, &result) {
		t.Fatal("completed replay", err)
	}
	if cmd, err := s.NextFile(ctx, cert); err != nil || cmd != nil {
		t.Fatal("completed file redelivered", err)
	}
	if _, _, err := s.AdmitExec(ctx, "operator", execProject, start.MachineID, "exec", execInput()); err != nil {
		t.Fatal("completed file retained slot", err)
	}
}
