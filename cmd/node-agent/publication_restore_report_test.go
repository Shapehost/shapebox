package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/nodeclient"
)

// SNP-56 (b): the journal names the typed cause once per operation and class,
// while the per-pass line the A6 runbook watches stays.
func TestPublicationRestoreReportNamesCauseOnce(t *testing.T) {
	op := strings.Repeat("2", 32)
	var out bytes.Buffer
	for attempt := 1; attempt <= 3; attempt++ {
		reportPublicationRestoreFailures(&out, []nodeclient.PublicationRestoreFailure{{OperationID: op, Class: nodeclient.PublicationRestoreIntegrityMismatch, Attempt: attempt, RetryAfter: 15 * time.Second}})
	}
	reportPublicationRestoreFailures(&out, []nodeclient.PublicationRestoreFailure{{OperationID: op, Class: nodeclient.PublicationRestoreStoreUnreadable, Attempt: 1}, {Class: nodeclient.PublicationRestoreJournal, Attempt: 4}})
	want := "Publication restore incomplete; retaining exact import identity and reservations\n" +
		"Publication restore failed: operation=" + op + " class=integrity_mismatch attempt=1 retry_after=15s\n" +
		"Publication restore incomplete; retaining exact import identity and reservations\n" +
		"Publication restore incomplete; retaining exact import identity and reservations\n" +
		"Publication restore incomplete; retaining exact import identity and reservations\n" +
		"Publication restore failed: operation=" + op + " class=store_unreadable attempt=1 retry_after=0s\n"
	if out.String() != want {
		t.Fatalf("report:\n%s\nwant:\n%s", out.String(), want)
	}
}

// SNP-56 (a): the report that makes a restore terminal is named once, with
// the counted failures; earlier counted reports add nothing.
func TestPublicationRestoreReportNamesTerminalFailure(t *testing.T) {
	op := strings.Repeat("2", 32)
	var out bytes.Buffer
	reportPublicationRestoreFailures(&out, []nodeclient.PublicationRestoreFailure{{OperationID: op, Class: nodeclient.PublicationRestoreStoreMissing, Attempt: 4, RetryAfter: 2 * time.Minute, Counted: 4}})
	reportPublicationRestoreFailures(&out, []nodeclient.PublicationRestoreFailure{{OperationID: op, Class: nodeclient.PublicationRestoreStoreMissing, Attempt: 5, RetryAfter: 4 * time.Minute, Counted: 5, Terminal: true}})
	want := "Publication restore incomplete; retaining exact import identity and reservations\n" +
		"Publication restore incomplete; retaining exact import identity and reservations\n" +
		"Publication restore failed terminally; releasing through abort: operation=" + op + " class=store_missing attempt=5 retry_after=4m0s counted=5\n"
	if out.String() != want {
		t.Fatalf("report:\n%s\nwant:\n%s", out.String(), want)
	}
}

func TestPublicationRestoreReportDelayedTerminal(t *testing.T) {
	op := strings.Repeat("3", 32)
	var out bytes.Buffer
	reportPublicationRestoreTerminal(&out, nodeclient.PublicationRestoreFailure{OperationID: op, Class: nodeclient.PublicationRestoreStoreMissing, Attempt: 1, RetryAfter: 4 * time.Minute, Counted: 5, Terminal: true})
	if out.String() != "Publication restore failed terminally; releasing through abort: operation="+op+" class=store_missing attempt=1 retry_after=4m0s counted=5\n" {
		t.Fatalf("delayed notice: %q", out.String())
	}
}
