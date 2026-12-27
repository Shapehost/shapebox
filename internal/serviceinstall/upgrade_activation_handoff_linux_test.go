package serviceinstall

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestUpgradeActivationHandoff(t *testing.T) {
	for _, path := range []string{"target", "restored"} {
		for _, mode := range []string{"stable", "job", "missing", "invocation", "changed", "started", "process", "cancel", "stamp"} {
			t.Run(path+"/"+mode, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
				defer cancel()
				gate := &testHelperStartGate{running: make(chan struct{}), ready: make(chan struct{})}
				run := func(step context.Context) error {
					close(gate.running)
					select {
					case <-gate.ready:
						return nil
					case <-step.Done():
						return step.Err()
					}
				}
				proc := upgradeHelperProcess{pid: 42, start: 9, digest: strings.Repeat("a", 64),
					executable: upgradeJournalStamp{Dev: 1, Ino: 3, Size: 512}}
				if path == "restored" {
					proc.digest = strings.Repeat("b", 64)
					proc.executable.Ino++
				}
				const invocation = "0123456789abcdef0123456789abcdef"
				released, accepted := false, false
				handoff := activationHandoff{
					stamp: proc.executable,
					observe: func(_ context.Context, pid int) (upgradeHelperProcess, activatingHelper, error) {
						p := proc
						a := activatingHelper{job: "87"}
						a.unit.MainPID, a.unit.invocation = pid, invocation
						a.unit.changed, a.unit.started = 100, 90
						if !released {
							if mode == "stamp" {
								p.executable.Ino++
							}
							return p, a, nil
						}
						switch mode {
						case "job":
							a.job = "88"
						case "missing":
							return upgradeHelperProcess{}, activatingHelper{}, ErrRecoveryRequired
						case "invocation":
							a.unit.invocation = strings.Repeat("b", 32)
						case "changed":
							a.unit.changed++
						case "started":
							a.unit.started++
						case "process":
							p.start++
						case "cancel":
							cancel()
						}
						return p, a, nil
					},
					release: func(context.Context) error {
						released = true
						return nil
					},
					accept: func(_ context.Context, p upgradeHelperProcess, id string) error {
						accepted = true
						if !released || p != proc || id != invocation {
							t.Fatal("incorrect helper identity")
						}
						return nil
					},
				}
				err := handoff.dispatch(ctx, gate, run)
				ok := mode == "stable"
				if (ok && err != nil) || (!ok && err != ErrRecoveryRequired) ||
					released != (mode != "stamp") || accepted != ok || gate.closed != ok || gate.aborted == ok {
					t.Fatal("unexpected handoff", err, released, accepted, gate.closed, gate.aborted)
				}
				select {
				case <-gate.ready:
					if !ok {
						t.Fatal("setup permitted after drift")
					}
				default:
					if ok {
						t.Fatal("setup blocked for stable job")
					}
				}
			})
		}
	}
}
