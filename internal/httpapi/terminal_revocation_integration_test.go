//go:build integration

package httpapi

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/guestpty"
	"github.com/shapehost/shapebox/internal/machines"
)

// Exercise the post-relay check independently of the five-second idle poll.
// A caller authorized when the read started can lose access before reply.
func TestTerminalGatewayPermissionChangeDuringRead(t *testing.T) {
	checkTerminalPermissionChange(t, terminalFrame{Op: "read", MaxBytes: 128})
}

func TestTerminalGatewayPermissionChangeDuringMutation(t *testing.T) {
	for _, frame := range []terminalFrame{
		{Op: "input", Sequence: 1, Data: []byte("x")},
		{Op: "resize", Sequence: 1, Rows: 30, Cols: 100},
	} {
		t.Run(frame.Op, func(t *testing.T) { checkTerminalPermissionChange(t, frame) })
	}
}

func checkTerminalPermissionChange(t *testing.T, frame terminalFrame) {
	t.Helper()
	for _, change := range []string{"unchanged", "remove", "demote", "absolute_lifetime"} {
		t.Run(change, func(t *testing.T) {
			waitExpiry := frame.Op == "read" && os.Getenv("SHAPEBOX_TERMINAL_LEASE_EXPIRY") == "1" && (change == "remove" || change == "demote")
			if waitExpiry {
				t.Parallel()
			}
			dispatched, release := make(chan struct{}), make(chan struct{})
			f, machine, ctx, exchanges, _ := terminalGatewayWithGate(t, frame.Op, func(ctx context.Context) {
				close(dispatched)
				select {
				case <-release:
				case <-ctx.Done():
				}
			})
			var token string
			var revoke func()
			if change == "demote" {
				token, revoke = gatewayOperatorForDemotion(t, f)
			} else {
				token, revoke = gatewayMember(t, f, f.project, "operator")
			}
			base := "/v1/projects/" + f.project + "/machines/" + machine + "/terminals"
			var created struct {
				Terminal machines.TerminalSession `json:"terminal"`
			}
			terminalPOST(t, f, base, token, `{"key":"permission-boundary","open_spec":{"rows":24,"cols":80,"idle_timeout_ms":60000,"max_lifetime_ms":120000}}`, 202, &created)
			path := base + "/" + created.Terminal.ID
			const body = `{"mode":"control"}`
			var issue struct {
				Ticket string `json:"ticket"`
			}
			terminalPOST(t, f, path+"/tickets", token, body, 201, &issue)
			beforeAttach := time.Now()
			c := terminalBrowser(t, f, path, token, issue.Ticket)
			var opened guestpty.Result
			if err := terminalRead(ctx, c, &opened); err != nil || opened.Status != "running" {
				t.Fatal("opening terminal", err)
			}
			var lease string
			var expiry time.Time
			if err := f.db.QueryRowContext(ctx, `SELECT attachment_id,attachment_expires_at FROM terminal_sessions WHERE id=$1`, created.Terminal.ID).Scan(&lease, &expiry); err != nil || lease == "" {
				t.Fatal("missing initial lease", err)
			}
			before := exchanges.Load()
			if err := terminalWrite(ctx, c, frame); err != nil {
				t.Fatal(err)
			}
			select {
			case <-dispatched:
			case <-ctx.Done():
				t.Fatal(frame.Op, "was not dispatched")
			}
			wantReason := closeUnauthorized
			switch change {
			case "absolute_lifetime":
				// Age only the terminal while the node holds the response.
				// Its attachment and login must still be valid independently.
				var expired bool
				err := f.db.QueryRowContext(ctx, `UPDATE terminal_sessions
 SET created_at=created_at-interval '2 hours', expires_at=expires_at-interval '2 hours'
 WHERE id=$1 AND attachment_id=$2 AND expires_at>clock_timestamp()
 RETURNING expires_at<=clock_timestamp() AND attachment_expires_at>clock_timestamp()`,
					created.Terminal.ID, lease).Scan(&expired)
				if err != nil || !expired {
					close(release)
					t.Fatal("expected expired terminal with a live attachment", err)
				}
				wantReason = closeSessionEnded
			case "remove", "demote":
				revoke()
			}
			close(release)
			if change == "unchanged" {
				var output guestpty.Result
				wantData := ""
				if frame.Op == "read" {
					wantData = "private-terminal-output"
				}
				if err := terminalRead(ctx, c, &output); err != nil || output.Status != "running" || string(output.Data) != wantData || output.WriterLease != "" {
					t.Fatal(frame.Op, "expected ordinary response", err)
				}
				if frame.Op != "read" && output.NextSequence != frame.Sequence+1 {
					t.Fatal("missing mutation acknowledgement")
				}
				if frame.Op == "resize" && (output.Rows != frame.Rows || output.Cols != frame.Cols) {
					t.Fatal("unexpected resize result")
				}
			} else {
				// Do not drain messages on the way to a close. Even one frame is a failure.
				_, _, err := c.Read(ctx)
				var closed websocket.CloseError
				if !errors.As(err, &closed) {
					t.Fatal("expected immediate close without output", err)
				}
				wantClose(t, closed, wantReason)
				if elapsed := time.Since(beforeAttach); elapsed >= 5*time.Second {
					t.Fatal("idle poll could have closed the connection", elapsed)
				} else {
					t.Logf("attachment through refusal: %s", elapsed)
				}
				if _, err = f.service.Authenticate(ctx, token); err != nil {
					t.Fatal("login should still work", err)
				}
				if change == "absolute_lifetime" {
					var refusal map[string]string
					terminalPOST(t, f, path+"/tickets", token, body, 409, &refusal)
					if len(refusal) != 1 || refusal["error"] != "conflict" {
						t.Fatal("expected new ticket refusal after terminal expiry")
					}
				} else {
					checkTicketDenied(t, f, path, token, body)
				}
				// Detach itself checks membership. If the lease remains, it must
				// never extend after loss of access. Allow immediate cleanup too.
				checkLease := func(t *testing.T, ctx context.Context) bool {
					t.Helper()
					var ok, elapsed bool
					err := f.db.QueryRowContext(ctx, `SELECT (attachment_id IS NULL AND attachment_expires_at IS NULL)
 OR (attachment_id=$2 AND attachment_expires_at<=$3), clock_timestamp()>=$3
 FROM terminal_sessions WHERE id=$1`, created.Terminal.ID, lease, expiry).Scan(&ok, &elapsed)
					if err != nil || !ok {
						t.Fatal("unexpected attachment after refusal", err)
					}
					return elapsed
				}
				checkLease(t, ctx)
				if waitExpiry {
					t.Run("natural_expiry", func(t *testing.T) {
						deadline, cancel := context.WithTimeout(t.Context(), machines.TerminalAttachmentLifetime+5*time.Second)
						defer cancel()
						// The lease belongs to PostgreSQL's clock. Bound the wait
						// locally without comparing clocks on different machines.
						poll := time.NewTicker(250 * time.Millisecond)
						defer poll.Stop()
						for !checkLease(t, deadline) {
							select {
							case <-poll.C:
							case <-deadline.Done():
								t.Fatal("expiry outside lease bound")
							}
						}
					})
				}
			}
			if frame.Op != "read" {
				var sequence int64
				if err := f.db.QueryRowContext(ctx, `SELECT idle_input_sequence FROM terminal_sessions WHERE id=$1`, created.Terminal.ID).Scan(&sequence); err != nil {
					t.Fatal(err)
				}
				var want int64
				if frame.Op == "input" && change == "unchanged" {
					want = 1
				}
				if sequence != want {
					t.Fatalf("idle input sequence %d, want %d", sequence, want)
				}
			}
			if exchanges.Load() != before+1 {
				t.Fatal("unexpected additional dispatch")
			}
		})
	}
}
