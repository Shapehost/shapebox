//go:build integration

package httpapi

import (
	"crypto/x509"
	"errors"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/guestdesktop"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"github.com/shapehost/shapebox/internal/guestpty"
	"github.com/shapehost/shapebox/internal/machines"
)

// This exercises real PostgreSQL store authority with a bootstrapped account and
// recorded runtime evidence. It does not run a guest or claim live stream closure.
func TestPasswordMutationRevokesPreviewTerminalAndDesktopAuthority(t *testing.T) {
	for _, method := range []string{"self_service", "local_administrator"} {
		t.Run(method, func(t *testing.T) {
			f, machine, _ := terminalRunningFixture(t)
			ctx := f.ctx
			s := f.handler.machines
			p, err := f.service.Authenticate(ctx, f.token)
			if err != nil {
				t.Fatal(err)
			}
			// Reuse the fixture's current certificate; issuing another would violate
			// the production single-active-certificate constraint.
			var certificateDER []byte
			if err = f.db.QueryRowContext(ctx, `SELECT certificate_pem FROM node_certificates WHERE node_id='node-a' AND status='active'`).Scan(&certificateDER); err != nil {
				t.Fatal(err)
			}
			cert, err := x509.ParseCertificate(certificateDER)
			if err != nil {
				t.Fatal(err)
			}
			host := "password.preview.test"
			route, _, err := s.CreatePreview(ctx, p, f.project, machine, "password-preview", 8080, host)
			if err != nil {
				t.Fatal(err)
			}
			discovery, _, err := s.PreviewDiscovery(ctx, p, f.project, machine, route.ID)
			if err != nil {
				t.Fatal(err)
			}
			hash, _ := discovery.SHA256()
			_, err = s.CompletePreviewDiscovery(ctx, cert, guestpreview.DiscoveryResult{Version: 1, Discovery: discovery, RequestSHA256: hash, Epochs: guestpreview.Epochs{GuestBootID: "01234567-89ab-cdef-0123-456789abcdef", AgentEpoch: strings.Repeat("a", 32)}})
			if err != nil {
				t.Fatal(err)
			}
			ticket, err := s.IssuePreviewTicket(ctx, p, f.project, machine, route.ID)
			if err != nil {
				t.Fatal(err)
			}
			session, err := s.ConsumePreviewTicket(ctx, ticket.Token, host)
			if err != nil {
				t.Fatal(err)
			}
			preview, err := s.AttachPreview(ctx, session.Token, host)
			if err != nil {
				t.Fatal(err)
			}
			pendingPreview, err := s.IssuePreviewTicket(ctx, p, f.project, machine, route.ID)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = s.CheckPreviewAttachment(ctx, session.Token, host, preview.Identity.AttachmentID); err != nil {
				t.Fatal(err)
			}

			terminal, _, err := s.CreateTerminal(ctx, p, f.project, machine, "password-terminal", guestpty.OpenSpec{Rows: 24, Cols: 80, IdleTimeoutMS: 60000, MaxLifetimeMS: 120000})
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err = s.TerminalDiscovery(ctx, p, f.project, machine, terminal.ID); err != nil {
				t.Fatal(err)
			}
			terminal, err = s.BindTerminalEpoch(ctx, p, f.project, machine, terminal.ID, strings.Repeat("b", 32))
			if err != nil {
				t.Fatal(err)
			}
			tt, err := s.IssueTerminalTicket(ctx, p, f.project, machine, terminal.ID, "control")
			if err != nil {
				t.Fatal(err)
			}
			ta, err := s.ConsumeTerminalTicketFor(ctx, p, f.project, machine, terminal.ID, tt.Token)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = s.RenewTerminalAttachment(ctx, p, f.project, machine, terminal.ID, ta.ID); err != nil {
				t.Fatal(err)
			}

			desktop, _, err := s.CreateDesktop(ctx, p, f.project, machine, "password-desktop", "control")
			if err != nil {
				t.Fatal(err)
			}
			dd, _, err := s.DesktopDiscovery(ctx, p, f.project, machine, desktop.ID)
			if err != nil {
				t.Fatal(err)
			}
			dh, _ := dd.SHA256()
			_, err = s.CompleteDesktopDiscovery(ctx, cert, guestdesktop.DiscoveryResult{Version: 1, Discovery: dd, RequestSHA256: dh, Epochs: guestdesktop.Epochs{GuestBootID: "01234567-89ab-cdef-0123-456789abcdef", AgentEpoch: strings.Repeat("a", 32), DesktopEpoch: strings.Repeat("b", 32)}})
			if err != nil {
				t.Fatal(err)
			}
			dt, err := s.IssueDesktopTicket(ctx, p, f.project, machine, desktop.ID)
			if err != nil {
				t.Fatal(err)
			}
			da, err := s.ConsumeDesktopTicketFor(ctx, p, f.project, machine, desktop.ID, dt.Token)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = s.CheckDesktopAttachment(ctx, p, f.project, machine, desktop.ID, da.Identity.AttachmentID); err != nil {
				t.Fatal(err)
			}

			if method == "self_service" {
				_, err = f.service.ChangePassword(ctx, f.token, "long HTTP events password", "replacement HTTP account password")
			} else {
				_, err = f.service.RecoverLocalAdministrator(ctx, p.User.Email, "replacement HTTP account password")
			}
			if err != nil {
				t.Fatal(err)
			}
			denied := func(label string, err error) {
				t.Helper()
				if !errors.Is(err, machines.ErrUnauthorized) {
					t.Fatalf("%s: expected revoked-session refusal, got %v", label, err)
				}
			}
			_, err = s.CheckPreviewAttachment(ctx, session.Token, host, preview.Identity.AttachmentID)
			denied("preview check", err)
			_, err = s.RenewPreviewAttachment(ctx, session.Token, host, preview.Identity.AttachmentID)
			denied("preview renew", err)
			_, err = s.ConsumePreviewTicket(ctx, pendingPreview.Token, host)
			denied("pending preview ticket", err)
			_, err = s.RenewTerminalAttachment(ctx, p, f.project, machine, terminal.ID, ta.ID)
			denied("terminal renew", err)
			_, err = s.IssueTerminalTicket(ctx, p, f.project, machine, terminal.ID, "control")
			denied("terminal ticket", err)
			_, err = s.CheckDesktopAttachment(ctx, p, f.project, machine, desktop.ID, da.Identity.AttachmentID)
			denied("desktop check", err)
			_, err = s.RenewDesktopAttachment(ctx, p, f.project, machine, desktop.ID, da.Identity.AttachmentID)
			denied("desktop renew", err)
			// Preview cleanup is deliberately historical token-bound authority, so session
			// revocation must not strand its release. Terminal/desktop release requires a
			// live principal and is not asserted as an exception here.
			if err = s.ReleasePreviewAttachment(ctx, session.Token, host, preview.Identity.AttachmentID); err != nil {
				t.Fatal("preview cleanup stranded", err)
			}
		})
	}
}
