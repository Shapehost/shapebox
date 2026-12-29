package serviceinstall

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Use the signed synthetic launch fixture. No case supplies a freezer
// directory, DATA authority or a live supervisor packet.
func TestInstalledChild(t *testing.T) {
	reviewed, plan, observation, forward := launchScopeFixture(t, true)
	scope, err := installedLaunchScope(reviewed, plan, observation, forward)
	journalOK(t, err)
	for _, name := range []string{
		"matching", "nil_child", "empty_ticket", "ticket_suffix", "other_ticket", "other_path", "other_node",
		"other_plan", "other_observation", "other_units", "other_installation", "other_cleanup",
		"short_deadline", "extended_deadline", "canceled", "missing_image", "missing_control", "missing_stage",
		"aliased_stage", "preloaded_image", "preloaded_control", "preloaded_stage", "legacy_operator", "retry",
	} {
		t.Run(name, func(t *testing.T) {
			pin, err := os.Open(os.DevNull)
			journalOK(t, err)
			defer pin.Close()
			c := &installedChild{
				scope: scope, path: scope.dataDir, source: upgradeCurrentSource{NodeID: scope.node},
				next:     upgradeProposal{Plan: plan, Observation: observation, Review: "{}"},
				approval: upgradeProjectionApproval{DocumentSHA256: hash([]byte("{}"))},
				attempt: installedUpgradeAttempt{
					observation: &installerObservation{}, source: pin,
					exclusive: func(context.Context) error {
						t.Fatal("invalid child reached service exclusion")
						return ErrRecoveryRequired
					},
				},
			}
			trust := hash([]byte("observer"))
			ticket := scope.admissionTicket(trust)
			if len(ticket) == 0 {
				t.Fatal("missing launch ticket")
			}
			deadline := forward
			wantMatch := false
			switch name {
			case "nil_child":
				c = nil
			case "empty_ticket", "retry":
				ticket = nil
			case "ticket_suffix":
				ticket = append(ticket, '\n')
			case "other_ticket":
				other := scope
				other.forward = forward.Add(-time.Second)
				other.until = other.forward.Add(upgradeCleanupGrace)
				ticket = other.admissionTicket(trust)
			case "other_path":
				c.path += "-other"
			case "other_node":
				c.source.NodeID += "0"
			case "other_plan":
				c.next.Plan += " "
			case "other_observation":
				c.next.Observation += " "
			case "other_units":
				c.scope.units[0], c.scope.units[1] = c.scope.units[1], c.scope.units[0]
				ticket = c.scope.admissionTicket(trust)
			case "other_installation":
				c.scope.installation = hash(nil)
				ticket = c.scope.admissionTicket(trust)
			case "other_cleanup":
				c.scope.until = c.scope.until.Add(time.Second)
				ticket = c.scope.admissionTicket(trust)
			case "short_deadline":
				deadline = forward.Add(-time.Second)
			case "extended_deadline":
				deadline = forward.Add(time.Second)
			case "canceled":
			default:
				wantMatch = true
			}
			ctx, cancel := context.WithDeadline(t.Context(), deadline)
			defer cancel()
			if name == "canceled" {
				cancel()
			}
			if c != nil && (c.matches(ctx, ticket, trust) != wantMatch || c.used.Load()) {
				t.Fatal("incorrect ticket binding or premature consumption")
			}
			if name == "extended_deadline" {
				step, stop := context.WithDeadline(ctx, c.scope.forward)
				defer stop()
				if !c.matches(step, ticket, trust) {
					t.Fatal("cleanup allowance should be capped to the forward deadline")
				}
			}
			switch name {
			case "preloaded_image":
				c.attempt.launcherImage = pin
			case "preloaded_control":
				c.attempt.supervision = pin
			case "preloaded_stage":
				c.attempt.stageSocket = pin
			case "legacy_operator":
				c.attempt.operator = &installedOperator{}
			}
			var before installedUpgradeAttempt
			if c != nil {
				before = c.attempt
			}
			refuse := func(raw []byte) {
				t.Helper()
				image, err := os.Open("/proc/self/exe")
				journalOK(t, err)
				defer image.Close()
				control, stage, err := newStageSocketPair()
				journalOK(t, err)
				defer control.Close()
				defer stage.Close()
				switch name {
				case "missing_image":
					image = nil
				case "missing_control":
					control = nil
				case "missing_stage":
					stage = nil
				case "aliased_stage":
					stage = control
				}
				got, err := c.run(ctx, raw, image, control, stage)
				if err != ErrRecoveryRequired || got != (upgradegrant.Terminal{}) {
					t.Fatal("invalid child released a terminal", err)
				}
				for _, file := range []*os.File{image, control, stage} {
					if file != nil {
						if _, err := file.Stat(); !errors.Is(err, os.ErrClosed) {
							t.Fatal("retained inherited descriptor", err)
						}
					}
				}
				if _, err := pin.Stat(); err != nil {
					t.Fatal("consumed caller pin", err)
				}
				if c != nil && (!c.used.Load() || c.attempt.launcherImage != before.launcherImage ||
					c.attempt.supervision != before.supervision || c.attempt.stageSocket != before.stageSocket) {
					t.Fatal("reusable child or retained descriptor")
				}
			}
			refuse(ticket)
			if name == "retry" {
				refuse(scope.admissionTicket(trust))
			}
		})
	}
}

func TestInstalledResponse(t *testing.T) {
	reviewed, plan, obs, forward := launchScopeFixture(t, false)
	s, err := installedLaunchScope(reviewed, plan, obs, forward.Add(123*time.Nanosecond))
	journalOK(t, err)
	want := "shapebox/installed-upgrade/v1\n" + reviewed + "\n" + s.boot + "\n" + hash([]byte(obs)) + "\n" + forward.UTC().Format("2006-01-02T15:04:05") + ".000000123Z\n"
	if string(s.ticket()) != want {
		t.Fatal("ticket format")
	}
	const domain = "shapebox/installed-admission/v1"
	trust := hash([]byte("observer"))
	admission := domain + "\n" + hash([]byte(domain+"\x00"+trust+want)) + "\n"
	if string(s.admissionTicket(trust)) != admission || s.admissionTicket("") != nil || s.admissionTicket("invalid") != nil {
		t.Fatal("incorrect admission comparison")
	}
	var p upgradeJournalPlan
	journalOK(t, decode([]byte(plan), &p))
	terminal := upgradegrant.Terminal{Authorization: p.Binding.AuthorizationSHA256, Plan: reviewed, Receipt: hash(nil), Outcome: "completed"}
	for _, name := range []string{"valid", "plan", "authorization", "receipt", "outcome", "suffix", "wrong_source", "oversized"} {
		t.Run(name, func(t *testing.T) {
			r, src := terminal, plan
			switch name {
			case "plan":
				r.Plan = hash(nil)
			case "authorization":
				r.Authorization = hash(nil)
			case "receipt":
				r.Receipt = ""
			case "outcome":
				r.Outcome = "rolled_back"
			case "wrong_source":
				src += " "
			}
			raw := string(upgradeJSON(t, r))
			if name == "suffix" {
				raw += "\n"
			}
			if name == "oversized" {
				raw += string(make([]byte, 16<<10))
			}
			got, err := s.response(src, raw)
			if name == "valid" {
				if err != nil || got != terminal {
					t.Fatal("lost completion", err)
				}
			} else if err != ErrRecoveryRequired || got != (upgradegrant.Terminal{}) {
				t.Fatal("accepted invalid report")
			}
		})
	}
}
