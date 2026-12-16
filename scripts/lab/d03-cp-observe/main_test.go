package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func boolPtr(v bool) *bool    { return &v }
func strPtr(v string) *string { return &v }
func clone[T any](t *testing.T, v T) T {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out T
	if err = json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// fixture builds a fully released CP snapshot around the validator's typed cleanup fixture.
func fixture(t *testing.T) (snapshot, receipts, pins) {
	t.Helper()
	raw, err := os.ReadFile("../failed-network-terminal/testdata/cleanup.json")
	if err != nil {
		t.Fatal(err)
	}
	var cleanup hostruntime.OrdinaryResumeCleanupResult
	if err = json.Unmarshal(raw, &cleanup); err != nil || cleanup.SHA256() == "" {
		t.Fatal("cleanup fixture invalid", err)
	}
	c := cleanup.Command
	resume := c.Disposal.Command.Recovery.Command.Resume
	p := pins{resume.Identity.OperationID, resume.Manifest.CheckpointID, c.StartOperationID, strings.Repeat("f", 32), strings.Repeat("b", 64)}
	peer := hostruntime.DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: p.PeerOriginal, CommandSHA256: p.PeerCommand, DeleteOperationID: strings.Repeat("e", 32), ProfileSHA256: strings.Repeat("a", 64), DeletedAt: cleanup.CompletedAt, RuntimeStopped: true, DisksRemoved: true}
	peerRaw, _ := json.Marshal(peer)
	r := receipts{Version: 1, Scope: receiptsScope, ResumeOperationID: p.Resume, CheckpointID: p.Checkpoint, StartOperationID: c.StartOperationID, PeerOriginalOperationID: p.PeerOriginal, PeerCommandSHA256: peer.CommandSHA256, CleanupOperationID: c.OperationID, CleanupSHA256: cleanup.SHA256(), RecoverySHA256: c.Disposal.Command.Recovery.SHA256(), DisposalSHA256: c.Disposal.SHA256(), PeerDeleteOperationID: peer.DeleteOperationID, PeerDeleteSHA256: sum(peerRaw), CleanupCompletedAt: cleanup.CompletedAt, PeerDeletedAt: peer.DeletedAt}
	// PostgreSQL jsonb reorders keys; the typed digest must not depend on byte order.
	var generic map[string]any
	_ = json.Unmarshal(raw, &generic)
	stored, _ := json.Marshal(generic)
	released := func(id, op string) machineRow {
		return machineRow{ID: id, CurrentOperationID: op, DesiredState: "deleted", ObservedState: "deleted", ReservationReleased: boolPtr(true), ComputeReleased: boolPtr(true)}
	}
	s := snapshot{Version: 1, Scope: observationScope, Schema: retainedSchema, Database: retainedDatabase, ObservedAt: "2026-11-17T18:00:00.000000Z", TransactionReadOnly: "on", TransactionIsolation: "repeatable read",
		Cleanup:             &cleanupRow{OperationID: c.OperationID, ResumeOperationID: p.Resume, CheckpointID: p.Checkpoint, Status: "succeeded", Completed: true, Result: stored},
		PeerDeletion:        &deletionRow{MachineID: "peer-machine", OperationID: peer.DeleteOperationID, CreateOperationID: p.PeerOriginal, Status: "succeeded", Completed: true, ReceiptSHA256: strPtr(sum(peerRaw)), RuntimeReceipt: peerRaw},
		CheckpointMachineID: strPtr("primary-machine"),
		Machines:            []machineRow{released("peer-machine", p.PeerOriginal), released("primary-machine", p.Resume)},
	}
	return s, r, p
}

func TestAcceptsOnlyExactReleasedState(t *testing.T) {
	s, r, p := fixture(t)
	obs := []byte(`{"observation":1}`)
	a, err := evaluate(s, obs, r, p)
	if err != nil {
		t.Fatal(err)
	}
	want := acceptance{ObservationSHA256: sum(obs), CleanupOperationID: r.CleanupOperationID, CleanupSHA256: r.CleanupSHA256, PeerDeleteOperationID: r.PeerDeleteOperationID, PeerDeleteSHA256: r.PeerDeleteSHA256, PrimaryDeleted: true, PeerDeleted: true}
	if a != want {
		t.Fatalf("acceptance %+v", a)
	}
	// The output must be exactly the planner's cp_acceptance field set.
	raw, _ := json.Marshal(a)
	var fields map[string]any
	_ = json.Unmarshal(raw, &fields)
	if len(fields) != 9 {
		t.Fatal(fields)
	}
	if _, err = evaluate(s, obs, r, d03); err == nil {
		t.Fatal("synthetic fixture accepted under real d03 selectors")
	}
}

func TestRejectsEveryDeviation(t *testing.T) {
	cases := map[string]func(*snapshot, *receipts){
		"not read-only":        func(s *snapshot, _ *receipts) { s.TransactionReadOnly = "off" },
		"not repeatable read":  func(s *snapshot, _ *receipts) { s.TransactionIsolation = "read committed" },
		"bad time":             func(s *snapshot, _ *receipts) { s.ObservedAt = "yesterday" },
		"cleanup missing":      func(s *snapshot, _ *receipts) { s.Cleanup = nil },
		"cleanup pending":      func(s *snapshot, _ *receipts) { s.Cleanup.Status = "pending" },
		"cleanup incomplete":   func(s *snapshot, _ *receipts) { s.Cleanup.Completed = false },
		"cleanup other resume": func(s *snapshot, _ *receipts) { s.Cleanup.ResumeOperationID = strings.Repeat("0", 32) },
		"cleanup digest":       func(_ *snapshot, r *receipts) { r.CleanupSHA256 = strings.Repeat("c", 64) },
		"recovery digest":      func(_ *snapshot, r *receipts) { r.RecoverySHA256 = strings.Repeat("c", 64) },
		"disposal digest":      func(_ *snapshot, r *receipts) { r.DisposalSHA256 = strings.Repeat("c", 64) },
		"cleanup result edited": func(s *snapshot, _ *receipts) {
			s.Cleanup.Result = []byte(strings.Replace(string(s.Cleanup.Result), `"source_copies_removed":true`, `"source_copies_removed":false`, 1))
		},
		"cleanup result null": func(s *snapshot, _ *receipts) { s.Cleanup.Result = []byte("null") },
		"peer missing":        func(s *snapshot, _ *receipts) { s.PeerDeletion = nil },
		"peer pending":        func(s *snapshot, _ *receipts) { s.PeerDeletion.Status = "pending" },
		"peer other original": func(s *snapshot, _ *receipts) { s.PeerDeletion.CreateOperationID = strings.Repeat("1", 32) },
		"peer stored hash":    func(s *snapshot, _ *receipts) { s.PeerDeletion.ReceiptSHA256 = strPtr(strings.Repeat("d", 64)) },
		"peer no hash":        func(s *snapshot, _ *receipts) { s.PeerDeletion.ReceiptSHA256 = nil },
		"peer receipt edited": func(s *snapshot, _ *receipts) {
			s.PeerDeletion.RuntimeReceipt = []byte(strings.Replace(string(s.PeerDeletion.RuntimeReceipt), `"disks_removed":true`, `"disks_removed":false`, 1))
		},
		"peer command":         func(_ *snapshot, r *receipts) { r.PeerCommandSHA256 = strings.Repeat("c", 64) },
		"same machine":         func(s *snapshot, _ *receipts) { s.CheckpointMachineID = strPtr("peer-machine") },
		"primary missing":      func(s *snapshot, _ *receipts) { s.Machines = s.Machines[:1] },
		"extra machine":        func(s *snapshot, _ *receipts) { s.Machines = append(s.Machines, machineRow{ID: "other"}) },
		"primary running":      func(s *snapshot, _ *receipts) { s.Machines[1].ObservedState = "stopped" },
		"peer desired running": func(s *snapshot, _ *receipts) { s.Machines[0].DesiredState = "running" },
		"primary reservation":  func(s *snapshot, _ *receipts) { s.Machines[1].ReservationReleased = boolPtr(false) },
		"peer compute":         func(s *snapshot, _ *receipts) { s.Machines[0].ComputeReleased = nil },
		"checkpoint active":    func(s *snapshot, _ *receipts) { s.Machines[1].CheckpointsActive = 1 },
		"primary other op":     func(s *snapshot, _ *receipts) { s.Machines[1].CurrentOperationID = strings.Repeat("2", 32) },
		"machine hold":         func(s *snapshot, _ *receipts) { s.UnreleasedMachineReservations = 1 },
		"checkpoint hold":      func(s *snapshot, _ *receipts) { s.UnreleasedCheckpointReservations = 1 },
		"receipt scope":        func(_ *snapshot, r *receipts) { r.Scope = "other" },
		"receipt operation":    func(_ *snapshot, r *receipts) { r.CleanupOperationID = "x" },
		"receipt time":         func(_ *snapshot, r *receipts) { r.PeerDeletedAt = time.Time{} },
		"receipt start":        func(_ *snapshot, r *receipts) { r.StartOperationID = strings.Repeat("3", 32) },
		"cleanup time":         func(_ *snapshot, r *receipts) { r.CleanupCompletedAt = r.CleanupCompletedAt.Add(time.Nanosecond) },
		"peer time":            func(_ *snapshot, r *receipts) { r.PeerDeletedAt = r.PeerDeletedAt.Add(-time.Second) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			s, r, p := fixture(t)
			s, r = clone(t, s), clone(t, r)
			mutate(&s, &r)
			if _, err := evaluate(s, []byte("{}"), r, p); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

// The stored chain itself must carry the pinned start, even when an unauthenticated
// receipts file agrees with a different one.
func TestRejectsStoredChainOutsidePins(t *testing.T) {
	s, r, p := fixture(t)
	p.Start, r.StartOperationID = strings.Repeat("9", 32), strings.Repeat("9", 32)
	if _, err := evaluate(s, []byte("{}"), r, p); err == nil || !strings.Contains(err.Error(), "failed d03 run") {
		t.Fatal("stored chain with another start accepted", err)
	}
}

func TestStrictReceipts(t *testing.T) {
	_, r, _ := fixture(t)
	good, _ := json.Marshal(r)
	if _, err := strictReceipts(good); err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	_ = json.Unmarshal(good, &fields)
	delete(fields, "peer_deleted_at")
	missing, _ := json.Marshal(fields)
	fields["peer_deleted_at"], fields["extra"] = r.PeerDeletedAt, true
	extra, _ := json.Marshal(fields)
	dup := []byte(strings.Replace(string(good), `{"version":1,`, `{"version":1,"version":1,`, 1))
	for name, raw := range map[string][]byte{"missing": missing, "extra": extra, "duplicate": dup, "trailing": append(append([]byte{}, good...), []byte(" {}")...), "array": []byte("[]")} {
		if _, err := strictReceipts(raw); err == nil {
			t.Fatal(name, "accepted")
		}
	}
}

func TestConnectAcceptsOnlyRetainedLoopbackDatabase(t *testing.T) {
	if db, err := connect([]byte("postgres://role:secret@127.0.0.1:5432/agents_cloud_test?sslmode=disable\n")); err != nil {
		t.Fatal(err)
	} else {
		db.Close()
	}
	for _, dsn := range []string{
		"postgres://role:secret@10.0.0.5:5432/agents_cloud_test",
		"postgres://role:secret@127.0.0.1:5433/agents_cloud_test",
		"postgres://role:secret@127.0.0.1:5432/other",
		"postgres://role:secret@127.0.0.1:5432,10.0.0.5:5432/agents_cloud_test",
		"host=/var/run/postgresql dbname=agents_cloud_test",
		"not a dsn %%",
	} {
		if db, err := connect([]byte(dsn)); err == nil {
			db.Close()
			t.Fatal("accepted", dsn)
		}
	}
}

func TestPrivateInputRefusesUnsafeFiles(t *testing.T) {
	dir := t.TempDir()
	if protectedAncestry("/") != nil || protectedAncestry(filepath.Join(dir, "missing")) == nil {
		t.Fatal("ancestry check")
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if protectedAncestry(dir) == nil {
		t.Fatal("world-writable ancestor accepted")
	}
	if _, err := privateInput(filepath.Join(dir, "x"), 16); err == nil {
		t.Fatal("input under world-writable ancestor accepted")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// The remaining checks concern the file itself; shared temp roots are 1777.
	ancestry = func(string) error { return nil }
	t.Cleanup(func() { ancestry = protectedAncestry })
	write := func(name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	good := write("good", "x")
	if raw, err := privateInput(good, 16); err != nil || string(raw) != "x" {
		t.Fatal(raw, err)
	}
	open := write("open", "x")
	// A restrictive umask can strip the read bits at creation.
	if err := os.Chmod(open, 0o644); err != nil {
		t.Fatal(err)
	}
	big := write("big", "xxxx")
	link := filepath.Join(dir, "link")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	hard := write("hard", "x")
	if err := os.Link(hard, filepath.Join(dir, "hard2")); err != nil {
		t.Fatal(err)
	}
	empty := write("empty", "")
	for _, p := range []string{open, link, hard, empty, "relative", filepath.Join(dir, "missing")} {
		if _, err := privateInput(p, 16); err == nil {
			t.Fatal("accepted", p)
		}
	}
	if _, err := privateInput(big, 2); err == nil {
		t.Fatal("accepted oversized input")
	}
}

func TestObservationSQLIsReadOnlyConstant(t *testing.T) {
	upper := strings.ToUpper(observationSQL)
	for _, word := range []string{"INSERT", "UPDATE", "DELETE", "TRUNCATE", "DROP", "ALTER", "CREATE", "GRANT", "COPY", "LOCK", "NEXTVAL", "SETVAL", "PG_ADVISORY_\\w+", "FOR UPDATE", "FOR SHARE", "SET_CONFIG"} {
		if regexp.MustCompile(`\b` + word + `\b`).MatchString(upper) {
			t.Fatal("observation SQL contains", word)
		}
	}
	if strings.Contains(observationSQL, ";") {
		t.Fatal("observation SQL holds more than one statement")
	}
	if !readOnlyOptions.ReadOnly {
		t.Fatal("transaction options are not read-only")
	}
}
