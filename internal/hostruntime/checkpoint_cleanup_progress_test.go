package hostruntime

import (
	"context"
	"fmt"
	"io"
	"strings"
	"testing"
)

func TestCleanupProgressResponse(t *testing.T) {
	target := cleanupInspectionTargetFixture(t)
	first, latest := strings.Repeat("ab", 16), strings.Repeat("cd", 16)
	query := fmt.Sprintf(`{"checkpoint_id":%q,"command_sha256":%q,"first_challenge":%q}`,
		target.Suspended.Manifest.CheckpointID, target.Cleanup.SHA256(), first)
	reply := func(marker, last, state string, due bool) string {
		return fmt.Sprintf(`{"first_challenge":%q,"latest_challenge":%q,"state":%q,"d5_due":%t}`, marker, last, state, due)
	}
	due := reply(first, latest, "recorded", true)
	for _, tc := range []struct {
		name string
		body string
		want cleanupProgress
	}{
		{"pending", reply(first, first, "pending", false), cleanupProgress{first, first, "pending", false}},
		{"expired", reply(first, latest, "expired", false), cleanupProgress{first, latest, "expired", false}},
		{"journal_hold", reply(first, latest, "journal_hold", false), cleanupProgress{first, latest, "journal_hold", false}},
		{"recorded", reply(first, latest, "recorded", false), cleanupProgress{first, latest, "recorded", false}},
		{"due_first", reply(first, first, "recorded", true), cleanupProgress{first, first, "recorded", true}},
		{"due_later", due, cleanupProgress{first, latest, "recorded", true}},
		{"pending_due", reply(first, latest, "pending", true), cleanupProgress{}},
		{"expired_due", reply(first, latest, "expired", true), cleanupProgress{}},
		{"journal_due", reply(first, latest, "journal_hold", true), cleanupProgress{}},
		{"unknown_state", reply(first, latest, "released", false), cleanupProgress{}},
		{"foreign_marker", reply(latest, latest, "recorded", true), cleanupProgress{}},
		{"empty_latest", reply(first, "", "recorded", true), cleanupProgress{}},
		{"noncanonical_latest", reply(first, strings.ToUpper(latest), "recorded", true), cleanupProgress{}},
		{"duplicate", `{"d5_due":false,` + due[1:], cleanupProgress{}},
		{"extra", `{"grant":{},` + due[1:], cleanupProgress{}},
		{"missing_due", strings.Replace(due, `,"d5_due":true`, "", 1), cleanupProgress{}},
		{"trailing", due + "\n", cleanupProgress{}},
		{"oversize", due + strings.Repeat(" ", 2048), cleanupProgress{}},
		{"canceled", due, cleanupProgress{}},
		{"cancel_in_flight", due, cleanupProgress{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			wantCalls := 1
			if tc.name == "canceled" {
				cancel()
				wantCalls = 0
			}
			reader := strings.NewReader(tc.body)
			calls := 0
			got, err := receiveCleanupProgress(ctx, target, first, func(call context.Context, raw []byte) (io.ReadCloser, error) {
				calls++
				if string(raw) != query {
					t.Fatal("lookup did not bind the checkpoint, command and original marker")
				}
				if _, ok := call.Deadline(); !ok {
					t.Fatal("unbounded lookup")
				}
				if tc.name == "cancel_in_flight" {
					cancel()
				}
				return io.NopCloser(reader), nil
			})
			if calls != wantCalls {
				t.Fatalf("got %d lookup attempts, want %d", calls, wantCalls)
			}
			if tc.name == "oversize" && len(tc.body)-reader.Len() > 1025 {
				t.Fatal("read past the response limit and overflow byte")
			}
			if got != tc.want || (err == nil) != (tc.want.State != "") {
				t.Fatalf("got %+v, error %v, want %+v", got, err, tc.want)
			}
		})
	}
}
