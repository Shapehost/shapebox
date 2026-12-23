package main

import (
	"bytes"
	"strings"
	"testing"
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
		{"machine_id":"draining","state":"failed_releasing","staging_reserved_mib":32,"reference_held":true,"failure":{"last_class":"store_missing","terminal_failures":5,"terminal_class":"store_missing","terminal":true}},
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
		"Import machine draining: failed_releasing", "Current staging: 32 MiB; reference held true", "Terminal failure: store_missing",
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
