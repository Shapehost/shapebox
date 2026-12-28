package serviceinstall

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// Exercise both directions with kernel pipes. The child never receives
// installation authority, so only the standalone writer can emit a reply.
func TestInstalledChildStdio(t *testing.T) {
	reviewed, plan, observation, forward := launchScopeFixture(t, true)
	scope, err := installedLaunchScope(reviewed, plan, observation, forward)
	journalOK(t, err)
	var proposal upgradeJournalPlan
	journalOK(t, decode([]byte(plan), &proposal))
	terminal := upgradegrant.Terminal{
		Authorization: proposal.Binding.AuthorizationSHA256, Plan: reviewed,
		Receipt: hash([]byte("fixture receipt")), Outcome: "completed",
	}
	pipe := func(t *testing.T) (*os.File, *os.File) {
		t.Helper()
		r, w, err := os.Pipe()
		journalOK(t, err)
		t.Cleanup(func() { r.Close(); w.Close() })
		return r, w
	}
	ctx, cancel := context.WithDeadline(t.Context(), forward)
	defer cancel()
	trust := hash([]byte("observer"))
	ticket := scope.admissionTicket(trust)
	t.Run("ticket", func(t *testing.T) {
		other := scope
		other.observation = hash(nil)
		for _, raw := range [][]byte{ticket, nil, ticket[:len(ticket)-1], append(scope.admissionTicket(trust), 0),
			other.admissionTicket(trust), scope.ticket(), scope.admissionTicket(hash(nil))} {
			r, w := pipe(t)
			_, err := w.Write(raw)
			journalOK(t, err)
			journalOK(t, w.Close())
			got, err := readInstalledTicket(ctx, r, scope, trust)
			if bytes.Equal(raw, ticket) {
				if err != nil || !bytes.Equal(got, ticket) {
					t.Fatal("canonical ticket refused", err)
				}
			} else if err != ErrRecoveryRequired || len(got) != 0 {
				t.Fatal("invalid ticket returned data", len(raw), err)
			}
			journalOK(t, r.Close())
		}
	})
	t.Run("response", func(t *testing.T) {
		for _, mode := range []string{"valid", "other_plan", "other_grant", "other_review", "incomplete", "no_deadline", "canceled"} {
			body, result, step := plan, terminal, ctx
			switch mode {
			case "other_plan":
				body += " "
			case "other_grant":
				result.Authorization = hash(nil)
			case "other_review":
				result.Plan = hash(nil)
			case "incomplete":
				result.Outcome = ""
			case "no_deadline":
				step = context.WithoutCancel(ctx)
			case "canceled":
				canceled, stop := context.WithCancel(ctx)
				stop()
				step = canceled
			}
			r, w := pipe(t)
			err := writeInstalledResponse(step, w, scope, body, result)
			journalOK(t, w.Close())
			raw, readErr := io.ReadAll(r)
			journalOK(t, readErr)
			if mode == "valid" {
				got, parseErr := scope.response(plan, string(raw))
				if err != nil || parseErr != nil || got != terminal {
					t.Fatal("launcher rejected response", err, parseErr)
				}
			} else if err != ErrRecoveryRequired || len(raw) != 0 {
				t.Fatal("invalid response was not withheld", mode, err, len(raw))
			}
		}
	})
	t.Run("no_deadline", func(t *testing.T) {
		r, w := pipe(t)
		_, err := w.Write(ticket)
		journalOK(t, err)
		journalOK(t, w.Close())
		got, err := readInstalledTicket(context.WithoutCancel(ctx), r, scope, trust)
		if err != ErrRecoveryRequired || len(got) != 0 {
			t.Fatal("accepted unbounded input", err)
		}
	})
	t.Run("missing_eof", func(t *testing.T) {
		r, w := pipe(t)
		_, err := w.Write(ticket)
		journalOK(t, err)
		// A full prefix alone cannot exclude trailing input.
		watchdog := time.AfterFunc(5*time.Second, func() { w.Close() })
		defer watchdog.Stop()
		step, stop := context.WithTimeout(ctx, 100*time.Millisecond)
		defer stop()
		got, err := readInstalledTicket(step, r, scope, trust)
		if !watchdog.Stop() || err != ErrRecoveryRequired || len(got) != 0 {
			t.Fatal("unbounded or incomplete ticket read", err)
		}
	})
	t.Run("disconnected", func(t *testing.T) {
		r, w := pipe(t)
		journalOK(t, r.Close())
		if writeInstalledResponse(ctx, w, scope, plan, terminal) != ErrRecoveryRequired {
			t.Fatal("accepted disconnected parent")
		}
	})
	t.Run("fifo", func(t *testing.T) {
		name := t.TempDir() + "/input"
		journalOK(t, unix.Mkfifo(name, 0600))
		f, err := os.OpenFile(name, os.O_RDONLY|unix.O_NONBLOCK, 0)
		journalOK(t, err)
		defer f.Close()
		called := false
		err = installedPipeIO(ctx, f, forward, unix.O_RDONLY, func(*os.File) error { called = true; return nil })
		if err != ErrRecoveryRequired || called {
			t.Fatal("accepted a filesystem FIFO")
		}
	})
	t.Run("identity", func(t *testing.T) {
		a, b := pipe(t)
		c, d := pipe(t)
		image, err := os.Open("/proc/self/exe")
		journalOK(t, err)
		defer image.Close()
		control, stage, err := newStageSocketPair()
		journalOK(t, err)
		defer control.Close()
		defer stage.Close()
		for _, tc := range []struct {
			input, output, inherited *os.File
			want                     bool
		}{
			{a, d, control, true},
			{a, b, control, false},
			{b, d, control, false},
			{a, c, control, false},
			{a, d, b, false},
			{a, d, c, false},
		} {
			pair := installedChildPipes{tc.input, tc.output}
			if pair.separate(image, tc.inherited, stage) != tc.want {
				t.Fatal("unexpected pipe identity result", tc.want)
			}
		}
	})
	t.Run("blocked_output", func(t *testing.T) {
		r, w := pipe(t)
		conn, err := w.SyscallConn()
		journalOK(t, err)
		var size int
		var sizeErr error
		journalOK(t, conn.Control(func(fd uintptr) {
			size, sizeErr = unix.FcntlInt(fd, unix.F_GETPIPE_SZ, 0)
		}))
		journalOK(t, sizeErr)
		if size <= 0 || size > 1<<20 {
			t.Fatal("unexpected pipe capacity", size)
		}
		_, err = w.Write(make([]byte, size))
		journalOK(t, err)
		watchdog := time.AfterFunc(5*time.Second, func() { r.Close() })
		defer watchdog.Stop()
		step, stop := context.WithTimeout(ctx, 100*time.Millisecond)
		defer stop()
		err = writeInstalledResponse(step, w, scope, plan, terminal)
		if !watchdog.Stop() || err != ErrRecoveryRequired {
			t.Fatal("unbounded or successful blocked reply", err)
		}
	})
	for _, name := range []string{"unprovisioned", "suffix", "nil_child"} {
		t.Run(name, func(t *testing.T) {
			child := &installedChild{
				scope: scope, path: scope.dataDir, source: upgradeCurrentSource{NodeID: scope.node},
				next: upgradeProposal{Plan: plan, Observation: observation, Review: "{}"},
			}
			raw := scope.admissionTicket(trust)
			if name == "nil_child" {
				child = nil
			} else if name == "suffix" {
				raw = append(raw, '\n')
			}
			input, sender := pipe(t)
			reader, output := pipe(t)
			_, err := sender.Write(raw)
			journalOK(t, err)
			journalOK(t, sender.Close())
			image, err := os.Open("/proc/self/exe")
			journalOK(t, err)
			defer image.Close()
			control, stage, err := newStageSocketPair()
			journalOK(t, err)
			defer control.Close()
			defer stage.Close()
			err = child.runStdio(ctx, input, output, image, control, stage)
			if err != ErrRecoveryRequired || (child != nil && !child.used.Load()) {
				t.Fatal("child did not refuse and consume the attempt", err)
			}
			for _, f := range []*os.File{input, output, image, control, stage} {
				if _, err := f.Stat(); !errors.Is(err, os.ErrClosed) {
					t.Fatal("retained inherited file", err)
				}
			}
			out, err := io.ReadAll(reader)
			if err != nil || len(out) != 0 {
				t.Fatal("refusal emitted output", err, len(out))
			}
		})
	}
}
