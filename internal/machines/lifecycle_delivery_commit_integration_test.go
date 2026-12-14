//go:build integration

package machines

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

func TestCommandReceiptCommitConfirmation(t *testing.T) {
	for name, committed := range map[string]bool{"rollback": false, "lost_ack": true} {
		t.Run(name, func(t *testing.T) {
			f := schedulingFixture(t)
			f.capacity(t, "node-a", 1)
			cert := deliveryCert(t, f.db, f.ctx, "node-a")
			m, _, err := f.s.Create(f.ctx, "operator", "project", "receipt", f.template.ID)
			if err != nil {
				t.Fatal(err)
			}
			before := auditCount(t, f.ctx, f.db)
			fault := unconfirmedRelease(t, f.ctx, f.s, committed)
			if cmd, e := fault.NextCommand(f.ctx, cert); !errors.Is(e, errReleaseCommit) || cmd != nil {
				t.Errorf("provisional command: %v", e)
			}
			cmd, err := f.s.NextCommand(f.ctx, cert)
			if err != nil || cmd == nil || cmd.OperationID != m.OperationID {
				t.Fatal("command retry", err)
			}
			ack := func(store *Store) (CommandReceipt, error) {
				return store.AckCommand(f.ctx, cert, m.OperationID, cmd.SHA256())
			}
			checkFault := func() {
				t.Helper()
				if r, e := ack(fault); !errors.Is(e, errReleaseCommit) || r != (CommandReceipt{}) {
					t.Errorf("provisional receipt: %v", e)
				}
			}
			checkFault()
			next, err := f.s.NextCommand(f.ctx, cert)
			if err != nil || (next == nil) != committed || next != nil && next.SHA256() != cmd.SHA256() {
				t.Fatal("wrong delivery state", err)
			}
			first, err := ack(f.s)
			if err != nil || first.OperationID != m.OperationID || first.CommandSHA256 != cmd.SHA256() {
				t.Fatal("receipt retry", err)
			}
			checkFault()
			again, err := ack(f.s)
			if err != nil || again != first || auditCount(t, f.ctx, f.db) != before {
				t.Fatal("receipt replay", err)
			}
			if next, e := f.s.NextCommand(f.ctx, cert); e != nil || next != nil {
				t.Fatal("redelivery after receipt", e)
			}
			if compute, disk, held := n3Held(t, f, m.ID); !compute || !disk || !held {
				t.Fatal("lost create hold")
			}
		})
	}
}

func TestStopAndDeleteCommitConfirmation(t *testing.T) {
	for action, admit := range map[string]func(*Store, context.Context, string, string, string, string) (Deletion, bool, error){"stop": (*Store).Stop, "delete": (*Store).Delete} {
		for name, committed := range map[string]bool{"rollback": false, "lost_ack": true} {
			t.Run(action+"/"+name, func(t *testing.T) {
				s, db, ctx, cert, c, _ := deletionFixture(t)
				fault := unconfirmedRelease(t, ctx, s, committed)
				before := auditCount(t, ctx, db)
				request := func(store *Store) (Deletion, bool, error) {
					return admit(store, ctx, "operator", "project", c.MachineID, action)
				}
				checkFault := func() {
					t.Helper()
					if d, replay, e := request(fault); !errors.Is(e, errReleaseCommit) || replay || !reflect.DeepEqual(d, Deletion{}) {
						t.Errorf("provisional admission, replay %v: %v", replay, e)
					}
				}
				checkFault()
				d, replay, err := request(s)
				if err != nil || replay != committed || d.OperationID == "" {
					t.Fatal("admission retry", replay, err)
				}
				checkFault()
				again, replay, err := request(s)
				if err != nil || !replay || !reflect.DeepEqual(again, d) || auditCount(t, ctx, db) != before+1 {
					t.Fatal("replay or audit mismatch", err)
				}
				if action == "stop" {
					if a, e := fault.AuthorizeStop(ctx, cert, c.OperationID, c.SHA256()); !errors.Is(e, errReleaseCommit) || !reflect.DeepEqual(a, StopAuthorization{}) {
						t.Errorf("provisional stop grant: %v", e)
					}
					if a, e := s.AuthorizeStop(ctx, cert, c.OperationID, c.SHA256()); e != nil || a.StopOperationID != d.OperationID {
						t.Fatal("stop retry", e)
					}
				} else {
					if a, e := fault.AuthorizeDelete(ctx, cert, c.OperationID, c.SHA256()); !errors.Is(e, errReleaseCommit) || !reflect.DeepEqual(a, DeleteAuthorization{}) {
						t.Errorf("provisional delete grant: %v", e)
					}
					if a, e := s.AuthorizeDelete(ctx, cert, c.OperationID, c.SHA256()); e != nil || a.DeleteOperationID != d.OperationID {
						t.Fatal("delete retry", e)
					}
				}
				var held bool
				if err := db.QueryRowContext(ctx, "SELECT released_at IS NULL AND disk_released_at IS NULL FROM machine_reservations WHERE machine_id=$1", c.MachineID).Scan(&held); err != nil || !held {
					t.Fatal("reservation released", err)
				}
			})
		}
	}
}
