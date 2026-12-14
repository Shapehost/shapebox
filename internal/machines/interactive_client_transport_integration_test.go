//go:build integration

package machines

import (
	"errors"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/guestdesktop"
)

// All three browser tickets have a similar wire shape. A wrong transport
// must neither acquire authority nor consume the ticket at its real issuer.
func TestInteractiveTransportTicketIsolation(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	machine := start.MachineID
	terminal, _, err := s.CreateTerminal(ctx, p, execProject, machine, "transport-terminal", terminalTestSpec())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.BindTerminalEpoch(ctx, p, execProject, machine, terminal.ID, strings.Repeat("a", 32)); err != nil {
		t.Fatal(err)
	}
	desktop, _, err := s.CreateDesktop(ctx, p, execProject, machine, "transport-desktop", "control")
	if err != nil {
		t.Fatal(err)
	}
	discovery, _, err := s.DesktopDiscovery(ctx, p, execProject, machine, desktop.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.CompleteDesktopDiscovery(ctx, cert, desktopResult(discovery)); err != nil {
		t.Fatal(err)
	}
	const host = "transport.preview.test"
	preview, _, err := s.CreatePreview(ctx, p, execProject, machine, "transport-preview", 8080, host)
	if err != nil {
		t.Fatal(err)
	}
	route, _, err := s.PreviewDiscovery(ctx, p, execProject, machine, preview.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.CompletePreviewDiscovery(ctx, cert, previewResult(route)); err != nil {
		t.Fatal(err)
	}
	tt, err := s.IssueTerminalTicket(ctx, p, execProject, machine, terminal.ID, "control")
	if err != nil {
		t.Fatal(err)
	}
	dt, err := s.IssueDesktopTicket(ctx, p, execProject, machine, desktop.ID)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := s.IssuePreviewTicket(ctx, p, execProject, machine, preview.ID)
	if err != nil {
		t.Fatal(err)
	}
	transports := []struct {
		name, ticket string
		consume      func(string) error
	}{
		{"terminal", tt.Token, func(token string) error {
			_, err := s.ConsumeTerminalTicketFor(ctx, p, execProject, machine, terminal.ID, token)
			return err
		}},
		{"desktop", dt.Token, func(token string) error {
			_, err := s.ConsumeDesktopTicketFor(ctx, p, execProject, machine, desktop.ID, token)
			return err
		}},
		{"preview", pt.Token, func(token string) error {
			_, err := s.ConsumePreviewTicket(ctx, token, host)
			return err
		}},
	}
	for _, src := range transports {
		for _, dst := range transports {
			if src.name != dst.name && !errors.Is(dst.consume(src.ticket), ErrUnauthorized) {
				t.Fatalf("%s ticket was not rejected as unknown by %s", src.name, dst.name)
			}
		}
	}
	for _, transport := range transports {
		if err := transport.consume(transport.ticket); err != nil {
			t.Fatalf("%s ticket unavailable after misrouting: %v", transport.name, err)
		}
	}
}

func TestInteractiveTransportReleasedControllerCannotAffectViewer(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	operator := terminalTestPrincipal(t, db, ctx, "operator")
	viewer := terminalTestPrincipal(t, db, ctx, "viewer")
	machine := start.MachineID
	attach := func(mode guestdesktop.Mode) DesktopAttachment {
		t.Helper()
		p := operator
		if mode == guestdesktop.ModeView {
			p = viewer
		}
		session, _, err := s.CreateDesktop(ctx, p, execProject, machine, "transfer-"+string(mode), string(mode))
		if err != nil {
			t.Fatal(err)
		}
		discovery, _, err := s.DesktopDiscovery(ctx, p, execProject, machine, session.ID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.CompleteDesktopDiscovery(ctx, cert, desktopResult(discovery)); err != nil {
			t.Fatal(err)
		}
		ticket, err := s.IssueDesktopTicket(ctx, p, execProject, machine, session.ID)
		if err != nil {
			t.Fatal(err)
		}
		a, err := s.ConsumeDesktopTicketFor(ctx, p, execProject, machine, session.ID, ticket.Token)
		if err != nil || a.Identity.Mode != mode {
			t.Fatal("attach", mode, err)
		}
		return a
	}
	old := attach(guestdesktop.ModeControl)
	id := old.Identity.SessionID
	release := func() error {
		return s.ReleaseDesktopAttachment(ctx, operator, execProject, machine, id, old.Identity.AttachmentID)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
	current := attach(guestdesktop.ModeView)
	stale := guestdesktop.Request{Version: 1, Action: "renew", Identity: old.Identity, ExpiresAt: old.ExpiresAt}
	if _, err := s.AuthorizeDesktopRequest(ctx, operator, execProject, machine, id, stale); !errors.Is(err, ErrConflict) {
		t.Fatal("released control renewal", err)
	}
	if err := release(); err != nil {
		t.Fatal("late release", err)
	}
	open := guestdesktop.Request{Version: 1, Action: "open", Identity: current.Identity, ExpiresAt: current.ExpiresAt}
	open.Identity.Mode = guestdesktop.ModeControl
	if _, err := s.AuthorizeDesktopRequest(ctx, viewer, execProject, machine, current.Identity.SessionID, open); !errors.Is(err, ErrConflict) {
		t.Fatal("upgraded view grant", err)
	}
	open.Identity = current.Identity
	if _, err := s.AuthorizeDesktopRequest(ctx, viewer, execProject, machine, current.Identity.SessionID, open); err != nil {
		t.Fatal("viewer lost grant after stale control actions", err)
	}
}
