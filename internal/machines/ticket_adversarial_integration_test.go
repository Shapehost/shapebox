//go:build integration

package machines

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/executiongrant"
	fs "github.com/shapehost/shapebox/internal/guestfilestream"
)

// M7-03 adversarial ticket coverage for terminal, desktop, file-transfer and
// preview bootstrap tickets. Existing per-feature tests prove single use,
// concurrent consumption and wrong-session refusal. These tests add the threats
// that cross a boundary: a capability issued for project A replayed under a URL
// scope of project B by a user who legitimately owns both, a capability of one
// kind presented to another kind, and a capability presented after the issuing
// session was revoked. A refusal must never consume the capability.

const ticketForeignProject = "22222222222222222222222222222222"

// ticketTwoProjects returns a store with a running machine in execProject and a
// running machine in ticketForeignProject; "operator" is a writer of both.
func ticketTwoProjects(t *testing.T) (*Store, *sql.DB, context.Context, *x509.Certificate, Command, Command, auth.Principal) {
	t.Helper()
	s, db, ctx, cert, start, template := execStoreFixture(t)
	if _, e := db.ExecContext(ctx, `INSERT INTO projects(id,name) VALUES($1,'Foreign')`, ticketForeignProject); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'operator','owner')`, ticketForeignProject); e != nil {
		t.Fatal(e)
	}
	if e := s.ConfigureQuota(ctx, "admin", ticketForeignProject, Quota{Pool: "lab", Machines: 20, VCPUs: 100, MemoryMiB: 100000, DiskMiB: 100000}); e != nil {
		t.Fatal(e)
	}
	m, _, e := s.Create(ctx, "operator", ticketForeignProject, "foreign-machine", template.ID)
	if e != nil {
		t.Fatal(e)
	}
	c, e := s.NextCommand(ctx, cert)
	if e != nil || c == nil || c.MachineID != m.ID {
		t.Fatal(c, e)
	}
	if _, e = s.AckCommand(ctx, cert, c.OperationID, c.SHA256()); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.ObserveRuntime(ctx, cert, runtimeReport(*c, "running", true)); e != nil {
		t.Fatal(e)
	}
	return s, db, ctx, cert, start, *c, terminalTestPrincipal(t, db, ctx, "operator")
}

type ticketKind struct {
	name string
	// issue creates a resource in (project, machine) and returns its id and a fresh ticket.
	issue func(t *testing.T, s *Store, ctx context.Context, p auth.Principal, project, machine, key string) (string, string)
	// consume presents token under the given URL scope.
	consume func(s *Store, ctx context.Context, p auth.Principal, project, machine, id, token string) error
}

// previewTicketHost models the preview gateway: a bootstrap ticket is
// presented on the route host, a digest of (project, machine, key) like
// previeworigin.RouteHost. A URL scope that mixes identifiers therefore maps to
// a host no route owns, or to a foreign route's real host for its own ids.
func previewTicketHost(project, machine, key string) string {
	sum := sha256.Sum256([]byte(project + "\x00" + machine + "\x00" + key))
	return hex.EncodeToString(sum[:16]) + ".preview.test"
}

func adversarialTicketKinds(nodeCert *x509.Certificate) []ticketKind {
	previewKeys := map[string]string{}
	return []ticketKind{
		{
			name: "terminal",
			issue: func(t *testing.T, s *Store, ctx context.Context, p auth.Principal, project, machine, key string) (string, string) {
				t.Helper()
				r, _, e := s.CreateTerminal(ctx, p, project, machine, key, terminalTestSpec())
				if e != nil {
					t.Fatal(e)
				}
				if r, e = s.BindTerminalEpoch(ctx, p, project, machine, r.ID, strings.Repeat("a", 32)); e != nil {
					t.Fatal(e)
				}
				ticket, e := s.IssueTerminalTicket(ctx, p, project, machine, r.ID, "control")
				if e != nil {
					t.Fatal(e)
				}
				return r.ID, ticket.Token
			},
			consume: func(s *Store, ctx context.Context, p auth.Principal, project, machine, id, token string) error {
				_, e := s.ConsumeTerminalTicketFor(ctx, p, project, machine, id, token)
				return e
			},
		},
		{
			name: "desktop",
			issue: func(t *testing.T, s *Store, ctx context.Context, p auth.Principal, project, machine, key string) (string, string) {
				t.Helper()
				r, _, e := s.CreateDesktop(ctx, p, project, machine, key, "control")
				if e != nil {
					t.Fatal(e)
				}
				d, _, e := s.DesktopDiscovery(ctx, p, project, machine, r.ID)
				if e != nil {
					t.Fatal(e)
				}
				if _, e = s.CompleteDesktopDiscovery(ctx, nodeCert, desktopResult(d)); e != nil {
					t.Fatal(e)
				}
				ticket, e := s.IssueDesktopTicket(ctx, p, project, machine, r.ID)
				if e != nil {
					t.Fatal(e)
				}
				return r.ID, ticket.Token
			},
			consume: func(s *Store, ctx context.Context, p auth.Principal, project, machine, id, token string) error {
				_, e := s.ConsumeDesktopTicketFor(ctx, p, project, machine, id, token)
				return e
			},
		},
		{
			name: "file",
			issue: func(t *testing.T, s *Store, ctx context.Context, p auth.Principal, project, machine, key string) (string, string) {
				t.Helper()
				input := FileTransferInput{Action: "put", Name: "adversarial.bin", Size: 1024, ContentSHA256: strings.Repeat("a", 64)}
				r, _, e := s.CreateFileTransfer(ctx, p, project, machine, key, input)
				if e != nil {
					t.Fatal(e)
				}
				d, _, e := s.FileTransferDiscovery(ctx, p, project, machine, r.ID)
				if e != nil {
					t.Fatal(e)
				}
				hash, _ := d.SHA256()
				proof := fs.DiscoveryResult{Version: 2, Discovery: d, RequestSHA256: hash, GuestBootID: "01234567-89ab-cdef-0123-456789abcdef", AgentEpoch: strings.Repeat("b", 32)}
				if r, e = s.CompleteFileTransferDiscovery(ctx, nodeCert, proof); e != nil {
					t.Fatal(e)
				}
				c := *r.Command
				hash, _ = c.SHA256()
				descriptor := fs.Descriptor{Version: 2, TransferID: r.ID, CommandSHA256: hash, Size: c.Size, ContentSHA256: c.ContentSHA256}
				if _, _, e = s.AuthorizeFileTransfer(ctx, p, project, machine, r.ID, executiongrant.FileStreamPrepareScope, ""); e != nil {
					t.Fatal(e)
				}
				if r, e = s.CompleteFileTransferStatus(ctx, nodeCert, executiongrant.FileStreamPrepareScope, fs.Status{Command: c, State: "reserved", Descriptor: &descriptor}); e != nil || r.Phase != "allocated" {
					t.Fatal("allocate", e)
				}
				ticket, e := s.IssueFileTransferTicket(ctx, p, project, machine, r.ID)
				if e != nil {
					t.Fatal(e)
				}
				return r.ID, ticket.Ticket
			},
			consume: func(s *Store, ctx context.Context, p auth.Principal, project, machine, id, token string) error {
				_, _, e := s.ConsumeFileTransferTicket(ctx, p, project, machine, id, token)
				return e
			},
		},
		{
			// Preview bootstrap tickets are redeemed on the separate preview
			// origin without the dashboard cookie: the gateway presents only the
			// token and the request host, so p is deliberately unused.
			name: "preview",
			issue: func(t *testing.T, s *Store, ctx context.Context, p auth.Principal, project, machine, key string) (string, string) {
				t.Helper()
				r, _, e := s.CreatePreview(ctx, p, project, machine, key, 8080, previewTicketHost(project, machine, key))
				if e != nil {
					t.Fatal(e)
				}
				id := r.ID
				previewKeys[id] = key
				if _, _, e = s.PreviewDiscovery(ctx, p, project, machine, id); e != nil {
					t.Fatal(e)
				}
				if _, e = s.CompletePreviewDiscovery(ctx, nodeCert, previewResult(r.Discovery)); e != nil {
					t.Fatal(e)
				}
				ticket, e := s.IssuePreviewTicket(ctx, p, project, machine, id)
				if e != nil {
					t.Fatal(e)
				}
				return id, ticket.Token
			},
			consume: func(s *Store, ctx context.Context, _ auth.Principal, project, machine, id, token string) error {
				_, e := s.ConsumePreviewTicket(ctx, token, previewTicketHost(project, machine, previewKeys[id]))
				return e
			},
		},
	}
}

// A writer of both projects replays a project A capability under every URL scope
// that mixes project B identifiers. No variant may consume it; the capability then
// still works exactly once under its own scope.
func TestTicketCrossProjectScopeNeverConsumes(t *testing.T) {
	s, _, ctx, cert, a, b, p := ticketTwoProjects(t)
	for _, kind := range adversarialTicketKinds(cert) {
		t.Run(kind.name, func(t *testing.T) {
			idA, token := kind.issue(t, s, ctx, p, execProject, a.MachineID, kind.name+"-a")
			idB, _ := kind.issue(t, s, ctx, p, ticketForeignProject, b.MachineID, kind.name+"-b")
			for _, scope := range []struct{ name, project, machine, id string }{
				{"foreign-project", ticketForeignProject, a.MachineID, idA},
				{"foreign-project-machine", ticketForeignProject, b.MachineID, idA},
				{"foreign-everything", ticketForeignProject, b.MachineID, idB},
				{"own-project-foreign-machine", execProject, b.MachineID, idA},
				{"own-project-foreign-resource", execProject, a.MachineID, idB},
			} {
				if e := kind.consume(s, ctx, p, scope.project, scope.machine, scope.id, token); e == nil {
					t.Fatalf("%s consumed a project A capability", scope.name)
				}
			}
			if e := kind.consume(s, ctx, p, execProject, a.MachineID, idA, token); e != nil {
				t.Fatal("refused scopes consumed or damaged the capability", e)
			}
			if e := kind.consume(s, ctx, p, execProject, a.MachineID, idA, token); e == nil {
				t.Fatal("capability replayed after consumption")
			}
		})
	}
}

// Capabilities are domain separated: a valid token of one kind is never accepted
// as another kind for the same machine, and the refusal does not consume it.
func TestTicketKindsAreDomainSeparated(t *testing.T) {
	s, _, ctx, cert, a, _, p := ticketTwoProjects(t)
	kinds := adversarialTicketKinds(cert)
	ids := map[string]string{}
	tokens := map[string]string{}
	for _, kind := range kinds {
		ids[kind.name], tokens[kind.name] = kind.issue(t, s, ctx, p, execProject, a.MachineID, kind.name+"-domain")
	}
	for _, presented := range kinds {
		for _, target := range kinds {
			if presented.name == target.name {
				continue
			}
			if e := target.consume(s, ctx, p, execProject, a.MachineID, ids[target.name], tokens[presented.name]); e == nil {
				t.Fatalf("%s token accepted as %s", presented.name, target.name)
			}
		}
	}
	for _, kind := range kinds {
		if e := kind.consume(s, ctx, p, execProject, a.MachineID, ids[kind.name], tokens[kind.name]); e != nil {
			t.Fatalf("%s capability damaged by cross-kind refusal: %v", kind.name, e)
		}
	}
}

// An unconsumed capability dies with the issuing session: neither the revoked
// session nor a fresh session of the same user can redeem it, and a membership
// removal in the issuing project likewise refuses it.
func TestTicketRefusedAfterRevocationAndMembershipLoss(t *testing.T) {
	for _, cause := range []string{"session-revoked", "membership-removed"} {
		t.Run(cause, func(t *testing.T) {
			s, db, ctx, cert, a, _, p := ticketTwoProjects(t)
			kinds := adversarialTicketKinds(cert)
			ids := map[string]string{}
			tokens := map[string]string{}
			for _, kind := range kinds {
				ids[kind.name], tokens[kind.name] = kind.issue(t, s, ctx, p, execProject, a.MachineID, kind.name+"-"+cause)
			}
			var e error
			switch cause {
			case "session-revoked":
				_, e = db.ExecContext(ctx, `UPDATE auth_sessions SET revoked_at=clock_timestamp() WHERE id=$1`, p.SessionID)
			case "membership-removed":
				_, e = db.ExecContext(ctx, `DELETE FROM project_memberships WHERE project_id=$1 AND user_id='operator'`, execProject)
			}
			if e != nil {
				t.Fatal(e)
			}
			fresh := terminalTestPrincipal(t, db, ctx, "operator")
			for _, kind := range kinds {
				for _, actor := range []auth.Principal{p, fresh} {
					e := kind.consume(s, ctx, actor, execProject, a.MachineID, ids[kind.name], tokens[kind.name])
					if e == nil {
						t.Fatalf("%s redeemed after %s", kind.name, cause)
					}
					if !errors.Is(e, ErrUnauthorized) && !errors.Is(e, ErrConflict) {
						t.Fatalf("%s after %s: unexpected error class %v", kind.name, cause, e)
					}
				}
			}
		})
	}
}
