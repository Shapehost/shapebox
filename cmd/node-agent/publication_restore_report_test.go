package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/nodeclient"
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
