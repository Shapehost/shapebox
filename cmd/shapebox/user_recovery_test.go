package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSnapshotRecoveryHumanCurrentCharges(t *testing.T) {
	raw := []byte(`{"project_id":"p","publications":[{"publication":{"id":"pub","state":"released","remote_reserved_mib":999},"storage_label":"Independent storage (unqualified)","remote_reserved_mib":17,"staging_reserved_mib":0,"actions":{"cancel":{"eligible":false,"reason":"Already verified"}}}],"snapshots":[{"snapshot":{"id":"s","state":"deleted"},"local_available":false,"local_reserved_mib":0}]}`)
	var out bytes.Buffer
	if e := printSnapshotRecovery(&out, raw); e != nil {
		t.Fatal(e)
	}
	s := out.String()
	for _, want := range []string{"verified; source export released", "Current remote reservation: 17 MiB", "local available false", "off-host durability NOT qualified", "Already verified"} {
		if !strings.Contains(s, want) {
			t.Fatal(s)
		}
	}
	if strings.Contains(s, "999") {
		t.Fatal("historical amount displayed as current", s)
	}
}

func TestSnapshotRecoveryHumanRetentionAndImportFailures(t *testing.T) {
	raw := []byte(`{"project_id":"p","publications":[
		{"publication":{"id":"a","state":"released"}},
		{"publication":{"id":"b","state":"released"},"retention":"collecting","remote_reserved_mib":17},
		{"publication":{"id":"c","state":"released"},"retention":"collected"}
	],"restores":[
		{"machine_id":"new","state":"pending"},
		{"machine_id":"retry","state":"pending","failure":{"last_class":"timeout","terminal_failures":2,"terminal":false,"details":"private debug text"}},
		{"machine_id":"draining","state":"failed_releasing","staging_reserved_mib":40,"reference_held":true,"failure":{"last_class":"store_missing","terminal_failures":5,"terminal_class":"store_missing","terminal":true}},
		{"machine_id":"done","state":"failed","failure":{"last_class":"integrity_mismatch","terminal_failures":5,"terminal_class":"integrity_mismatch","terminal":true}}
	]}`)
	var out bytes.Buffer
	if err := printSnapshotRecovery(&out, raw); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	for _, want := range []string{
		"Retention: Retained", "Retention: collecting", "Retention: collected",
		"Last import failure: timeout", "Failures counted toward automatic abort: 2",
		"Import machine draining: failed_releasing", "Current staging: 40 MiB; reference held true", "Terminal failure: store_missing",
		"Import machine done: failed", "Current staging: 0 MiB; reference held false", "Terminal failure: integrity_mismatch",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in %s", want, s)
		}
	}
	if strings.Count(s, "Last import failure:") != 3 || strings.Count(s, "Terminal failure:") != 2 || strings.Contains(s, "private debug text") {
		t.Fatal(s)
	}
}

func TestSnapshotRecoveryHumanSeparatePublicationRetention(t *testing.T) {
	raw := []byte(`{"project_id":"p","snapshots":[{"snapshot":{"id":"s","state":"deleted"}}],"publications":[
		{"publication":{"id":"a","snapshot_id":"s","state":"released"},"remote_reserved_mib":17},
		{"publication":{"id":"b","state":"released"},"retention":"collected"},
		{"publication":{"id":"c","snapshot_id":"other\nrow","state":"verified"}}
	]}`)
	var out bytes.Buffer
	if err := printSnapshotRecovery(&out, raw); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	for _, want := range []string{
		"Deleting a local snapshot leaves its publications and their remote reservations in place.",
		"Source snapshot: \"s\"\n  Current remote reservation: 17 MiB",
		"Source snapshot: unavailable",
		`Source snapshot: "other\nrow"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in %s", want, s)
		}
	}
}

func TestSnapshotRecoveryHumanHistoricalDiskSizes(t *testing.T) {
	raw := []byte(`{"snapshots":[
		{"snapshot":{"id":"a","source_machine_id":"source","state":"deleted","manifest":{"root":{"bytes":256},"data":{"bytes":512}}},"local_reserved_mib":0},
		{"snapshot":{"id":"b","state":"pending"},"local_reserved_mib":128},
		{"snapshot":{"id":"c","manifest":{"root":{"bytes":12},"data":{"bytes":22}}},"manifest_invalid":true}
	]}`)
	var out bytes.Buffer
	if err := printSnapshotRecovery(&out, raw); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	if !strings.Contains(s, "Source machine: \"source\"\n  Captured disk sizes: root 256 bytes, data 512 bytes\n  Current local reservation: 0 MiB") ||
		strings.Count(s, "Captured disk sizes: unavailable") != 2 || !strings.Contains(s, "Current local reservation: 128 MiB") {
		t.Fatal(s)
	}
}

func TestSnapshotRecoveryHumanForkDisclosureBeforeActions(t *testing.T) {
	for _, raw := range []string{
		`{"snapshots":[{"snapshot":{"id":"s"},"actions":{"restore":{"eligible":true}}}]}`,
		`{"publications":[{"publication":{"id":"p"},"actions":{"restore":{"eligible":true}}}]}`,
	} {
		var out bytes.Buffer
		if err := printSnapshotRecovery(&out, []byte(raw)); err != nil {
			t.Fatal(err)
		}
		before, _, ok := strings.Cut(out.String(), "restore: request available")
		if !ok || strings.Count(before, "Fork disclosure:") != 1 {
			t.Fatal(out.String())
		}
		for _, phrase := range []string{"cold-boots", "same project", "root and data disks", "application data and credentials",
			"user SSH keys", "Android forks", "device identifiers", "ADB keys", "Only platform identity", "SSH host keys", "Memory and running processes"} {
			if !strings.Contains(before, phrase) {
				t.Errorf("missing %q before restore in %s", phrase, out.String())
			}
		}
	}
}

func TestSnapshotRecoveryHumanCancellationRefusal(t *testing.T) {
	raw := []byte(`{"publications":[
		{"publication":{"id":"a","node_id":"node","cancel_operation_id":"cancel","state":"canceling","cancellation_refusal":{
			"publication_id":"a","node_id":"node","cancel_operation_id":"cancel",
			"reason":"node_journal_full","journal_records":1024,"refusals":3,
			"first_refused_at":"2026-12-23T09:00:00.123456Z","last_refused_at":"2026-12-23T09:01:00Z",
			"details":"private debug text"}},"staging_reserved_mib":40,"source_reference_held":true},
		{"publication":{"id":"b","state":"canceling"}},
		{"publication":{"id":"c","state":"canceled","cancellation_refusal":{"reason":"stale"}}}
	]}`)
	var out bytes.Buffer
	if err := printSnapshotRecovery(&out, raw); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	for _, want := range []string{
		"Publication a: canceling", "staging 40 MiB; source reference held true",
		`Cancellation refused by node: "node_journal_full"`, "Journal records: 1024", "Refusals: 3",
		"First refusal: 2026-12-23T09:00:00.123456Z", "Last refusal: 2026-12-23T09:01:00Z",
		"Cancellation is still pending. Run shapebox user snapshot-recovery again to refresh the status.",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in %s", want, s)
		}
	}
	if strings.Count(s, "Cancellation refused by node:") != 1 || strings.Contains(s, "stale") || strings.Contains(s, "private debug text") {
		t.Fatal(s)
	}
	prefix, details, ok := strings.Cut(string(raw), `"cancellation_refusal":`)
	if !ok {
		t.Fatal("missing refusal fixture")
	}
	for _, field := range []string{"publication_id", "node_id", "cancel_operation_id"} {
		out.Reset()
		key := `"` + field + `":"`
		mismatch := prefix + `"cancellation_refusal":` + strings.Replace(details, key, key+"other-", 1)
		if err := printSnapshotRecovery(&out, []byte(mismatch)); err != nil || strings.Contains(out.String(), "Cancellation refused by node:") {
			t.Fatalf("mismatched %s: %v, %s", field, err, out.String())
		}
	}
}

func TestSnapshotRecoveryHumanCanceledExport(t *testing.T) {
	for _, tc := range []struct {
		name, state, retention string
		remote                 int
		eligible               bool
		reason, want           string
	}{
		{"eligible", "canceled_dispatched", "", 256, true, "", "shapebox user publication-delete"},
		{"fenced", "canceled_dispatched", "", 256, false, "Reboot recovery fence", "delete: unavailable — Reboot recovery fence"},
		{"missing reason", "canceled_dispatched", "", 256, false, "", "Ask an operator to check this publication"},
		{"waiting", "canceled_dispatched", "tombstoned", 256, false, "", "Deletion is pending"},
		{"collecting", "canceled_dispatched", "collecting", 256, false, "", "Deletion is pending"},
		{"collected", "canceled_dispatched", "collected", 256, false, "", ""},
		{"released charge", "canceled_dispatched", "", 0, false, "", ""},
		{"other state", "verified", "", 256, true, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := fmt.Sprintf(`{"publications":[{"publication":{"id":"pub","state":%q},"remote_reserved_mib":%d,"retention":%q,"actions":{"delete":{"eligible":%t,"reason":%q}}}]}`,
				tc.state, tc.remote, tc.retention, tc.eligible, tc.reason)
			var out bytes.Buffer
			if err := printSnapshotRecovery(&out, []byte(raw)); err != nil {
				t.Fatal(err)
			}
			s := out.String()
			if !strings.Contains(s, tc.want) || (tc.want == "" && strings.Contains(s, "Next step:")) ||
				strings.Contains(s, "shapebox user publication-delete") != (tc.name == "eligible") {
				t.Fatal(s)
			}
		})
	}
}

func TestSnapshotRecoveryCommandImportRelease(t *testing.T) {
	machine, operation, publication := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	type page struct{ query, body string }
	views := make(chan page, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/login":
			http.SetCookie(w, &http.Cookie{Name: "shapebox-dev", Value: "cookie", Path: "/", HttpOnly: true})
			json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": "user"}, "csrf": "csrf", "expires_at": time.Now().Add(time.Hour)})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/projects/project/snapshot-recovery":
			select {
			case view := <-views:
				if r.URL.RawQuery != view.query {
					t.Errorf("recovery query %q, want %q", r.URL.RawQuery, view.query)
				}
				io.WriteString(w, view.body)
			default:
				t.Error("unexpected recovery read")
				w.WriteHeader(http.StatusBadRequest)
			}
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	common := []string{"--origin", server.URL, "--dev-loopback", "--state-dir", dir}
	login := append([]string{"login", "--email", "operator@example.test", "--password-stdin"}, common...)
	if err = userCommandInput(login, strings.NewReader("password\n"), io.Discard); err != nil {
		t.Fatal(err)
	}
	args := append([]string{"snapshot-recovery", "--project", "project"}, common...)
	run := func(cmd []string, query, view string) string {
		t.Helper()
		views <- page{query, view}
		var out bytes.Buffer
		if err := userCommandInput(cmd, strings.NewReader(""), &out); err != nil {
			t.Fatal(err)
		}
		if len(views) != 0 {
			t.Fatal("command did not refresh recovery")
		}
		return out.String()
	}
	for _, step := range []struct {
		state   string
		staging int
		held    bool
	}{{"failed_releasing", 40, true}, {"failed", 0, false}} {
		view := fmt.Sprintf(`{"project_id":"project","snapshots":[],"publications":[],"restores":[
			{"machine_id":%q,"operation_id":%q,"publication_id":%q,"state":%q,
			"staging_reserved_mib":%d,"reference_held":%t,
			"failure":{"last_class":"store_missing","terminal_failures":5,"terminal_class":"store_missing","terminal":true}}],
			"next_restore_before":%q}`,
			machine, operation, publication, step.state, step.staging, step.held, operation)
		human := run(args, "restore_page=1", view)
		if !strings.Contains(human, "--restore-before "+operation) {
			t.Fatalf("missing page hint in %q", human)
		}
		for _, want := range []string{
			fmt.Sprintf("Import machine %s: %s; publication %s; operation %s", machine, step.state, publication, operation),
			fmt.Sprintf("Current staging: %d MiB; reference held %t", step.staging, step.held),
			"Last import failure: store_missing", "Failures counted toward automatic abort: 5", "Terminal failure: store_missing",
		} {
			if !strings.Contains(human, want) {
				t.Errorf("missing %q in %s", want, human)
			}
		}
		var expected bytes.Buffer
		if err := printUserResult(&expected, []byte(view)); err != nil {
			t.Fatal(err)
		}
		if raw := run(append(args, "--json"), "restore_page=1", view); raw != expected.String() {
			t.Errorf("unexpected JSON output %q", raw)
		}
	}
	older := `{"project_id":"project","snapshots":[],"publications":[],"restores":[]}`
	if human := run(append(args, "--restore-before", operation), "restore_page=1&restore_before="+operation, older); strings.Contains(human, "--restore-before") {
		t.Fatalf("page hint on last page in %q", human)
	}
}

func TestSnapshotRecoveryHumanReviewedUndo(t *testing.T) {
	raw := []byte(`{"publications":[
		{"publication":{"id":"a"},"retention":"tombstoned","tombstone_operation_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","actions":{"delete-revoke":{"eligible":true}}},
		{"publication":{"id":"b"},"retention":"tombstoned","tombstone_operation_id":"blocked","actions":{"delete-revoke":{"eligible":false}}},
		{"publication":{"id":"c"},"retention":"collecting","tombstone_operation_id":"started"}
	]}`)
	var out bytes.Buffer
	if err := printSnapshotRecovery(&out, raw); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	if strings.Count(s, "--tombstone-operation") != 1 || !strings.Contains(s, `--tombstone-operation "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"`) {
		t.Fatal(s)
	}
}

func TestSnapshotRecoveryHumanReviewedUndoRequiresValidOperation(t *testing.T) {
	id := strings.Repeat("a1", 16)
	for _, tc := range []struct {
		name, retention, operation string
		available                  bool
	}{
		{"current deletion", "tombstoned", id, true},
		{"missing", "tombstoned", "", false},
		{"short", "tombstoned", id[:31], false},
		{"long", "tombstoned", id + "a", false},
		{"uppercase", "tombstoned", strings.ToUpper(id), false},
		{"nonhex", "tombstoned", "g" + id[1:], false},
		{"collection started", "collecting", id, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			operation := ""
			if tc.operation != "" {
				operation = fmt.Sprintf(`"tombstone_operation_id":%q,`, tc.operation)
			}
			raw := fmt.Sprintf(`{"publications":[{"publication":{"id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","state":"released"},
				"retention":%q,%s"actions":{"delete-revoke":{"eligible":true}}}]}`, tc.retention, operation)
			var out bytes.Buffer
			if err := printSnapshotRecovery(&out, []byte(raw)); err != nil {
				t.Fatal(err)
			}
			s := out.String()
			if tc.available {
				if !strings.Contains(s, fmt.Sprintf("--tombstone-operation %q", id)) ||
					!strings.Contains(s, "publication-delete-revoke") || !strings.Contains(s, "delete-revoke: request available") {
					t.Fatal(s)
				}
				return
			}
			if strings.Contains(s, "--tombstone-operation") || strings.Contains(s, "publication-delete-revoke") ||
				strings.Contains(s, "delete-revoke: request available") || !strings.Contains(s, "delete-revoke: unavailable") ||
				!strings.Contains(strings.ToLower(s), "refresh") {
				t.Fatal(s)
			}
		})
	}
}

func TestSnapshotRecoveryRestoreBeforeFlag(t *testing.T) {
	id := strings.Repeat("a", 32)
	for _, args := range [][]string{
		{"snapshot-recovery", "--restore-before="},
		{"snapshot-recovery", "--restore-before", strings.ToUpper(id)},
		{"snapshot-recovery", "--restore-before", id + "0"},
		{"snapshot-recovery", "--restore-before", id, "--restore-before", id},
		{"snapshots", "--restore-before", id},
	} {
		if err := userCommandInput(args, strings.NewReader(""), io.Discard); err == nil || err.Error() != "invalid user command flags" {
			t.Errorf("%v: expected flag refusal, got %v", args, err)
		}
	}
}
