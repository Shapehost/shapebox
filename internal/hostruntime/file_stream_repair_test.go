package hostruntime

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/guestfilestreambridge"
)

// repairGuest is a fake guest bridge: each dial answers one repair request
// with answer(request).
type repairGuest struct {
	answer func(guestfilestreambridge.Request) *guestfilestreambridge.Response
	dials  atomic.Int32
	hold   chan struct{}
}

func (g *repairGuest) Inspect(context.Context) (Evidence, error) { return Evidence{}, nil }
func (g *repairGuest) Stop() error                               { return nil }
func (g *repairGuest) FileStreamDial(context.Context) (net.Conn, error) {
	g.dials.Add(1)
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		var q guestfilestreambridge.Request
		if guestfilestream.ReadMetadata(server, &q) != nil {
			return
		}
		if g.hold != nil {
			<-g.hold
		}
		if r := g.answer(q); r != nil {
			guestfilestream.WriteMetadata(server, *r)
		}
	}()
	return client, nil
}

func repairManager(t *testing.T, g *repairGuest) (*PersistentManager, string, string) {
	t.Helper()
	lock, e := os.CreateTemp(t.TempDir(), "lock")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { lock.Close() })
	op, sha := strings.Repeat("a", 32), strings.Repeat("b", 64)
	return &PersistentManager{ctx: context.Background(), lock: lock, session: g, active: PersistentStatus{State: "running", OperationID: op, CommandSHA256: sha}}, op, sha
}

func repairTarget() guestfilestream.RepairRequest {
	return guestfilestream.RepairRequest{Version: guestfilestream.RepairVersion, RepairID: strings.Repeat("7", 32), Target: &guestfilestream.JournalFault{TransferID: strings.Repeat("1", 32), Entry: "stray", Kind: guestfilestream.JournalUnknownEntry}, DryRun: true}
}

func answerWith(report guestfilestream.RepairReport) func(guestfilestreambridge.Request) *guestfilestreambridge.Response {
	return func(q guestfilestreambridge.Request) *guestfilestreambridge.Response {
		h, e := q.SHA256()
		if e != nil {
			return nil
		}
		return &guestfilestreambridge.Response{Version: guestfilestream.Version, RequestSHA256: h, Accepted: true, Repair: &report}
	}
}

func TestFileStreamRepairSendsOnlyTheOperatorRequest(t *testing.T) {
	q := repairTarget()
	plan := guestfilestream.RepairEvidence{Version: 1, RepairID: q.RepairID, TransferID: q.Target.TransferID, Entry: q.Target.Entry, Kind: q.Target.Kind, Action: guestfilestream.RepairActionEntry, Object: "file", Mode: 0100600, Size: 1, Device: 1, Inode: 2}
	var seen guestfilestreambridge.Request
	g := &repairGuest{}
	g.answer = func(r guestfilestreambridge.Request) *guestfilestreambridge.Response {
		seen = r
		return answerWith(guestfilestream.RepairReport{Version: 1, Plan: &plan})(r)
	}
	m, op, sha := repairManager(t, g)
	report, e := m.FileStreamRepair(context.Background(), FileStreamRepairRequest{OperationID: op, CommandSHA256: sha, Repair: q})
	if e != nil || report.Plan == nil || *report.Plan != plan || report.Applied {
		t.Fatal("repair", e, report)
	}
	if seen.Operation != "repair" || seen.Repair == nil || seen.Repair.RepairID != q.RepairID || *seen.Repair.Target != *q.Target || !seen.Repair.DryRun || seen.Command != nil || seen.Descriptor != nil || seen.Discovery != nil {
		t.Fatal("guest request", seen)
	}
	if lease := time.Until(seen.ExpiresAt); lease <= 0 || lease > fileStreamRepairLease {
		t.Fatal("lease", lease)
	}
}

func TestFileStreamRepairRefusals(t *testing.T) {
	q := repairTarget()
	unbound := guestfilestream.RepairReport{Version: 1, Applied: true} // an applied repair without a plan
	for _, tc := range []struct {
		name  string
		input func(op, sha string) FileStreamRepairRequest
		setup func(*PersistentManager)
		guest func(guestfilestreambridge.Request) *guestfilestreambridge.Response
		want  error
		dials int32
	}{
		{"held kind", func(op, sha string) FileStreamRepairRequest {
			r := q
			r.Target = &guestfilestream.JournalFault{TransferID: q.Target.TransferID, Kind: guestfilestream.JournalHeldPending}
			return FileStreamRepairRequest{op, sha, r}
		}, nil, nil, ErrInvalid, 0},
		{"traversal entry", func(op, sha string) FileStreamRepairRequest {
			r := q
			r.Target = &guestfilestream.JournalFault{TransferID: q.Target.TransferID, Entry: "../payload", Kind: guestfilestream.JournalUnknownEntry}
			return FileStreamRepairRequest{op, sha, r}
		}, nil, nil, ErrInvalid, 0},
		{"other operation", func(op, sha string) FileStreamRepairRequest {
			return FileStreamRepairRequest{strings.Repeat("c", 32), sha, q}
		}, nil, nil, ErrProfileConflict, 0},
		{"stopped", func(op, sha string) FileStreamRepairRequest { return FileStreamRepairRequest{op, sha, q} },
			func(m *PersistentManager) { m.active.State = "stopped" }, nil, ErrProfileConflict, 0},
		{"unbound report", func(op, sha string) FileStreamRepairRequest { return FileStreamRepairRequest{op, sha, q} },
			nil, answerWith(unbound), ErrRecoveryRequired, 1},
		{"no answer", func(op, sha string) FileStreamRepairRequest { return FileStreamRepairRequest{op, sha, q} },
			nil, func(guestfilestreambridge.Request) *guestfilestreambridge.Response { return nil }, nil, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := &repairGuest{answer: tc.guest}
			m, op, sha := repairManager(t, g)
			if tc.setup != nil {
				tc.setup(m)
			}
			_, e := m.FileStreamRepair(context.Background(), tc.input(op, sha))
			if e == nil || tc.want != nil && !errors.Is(e, tc.want) {
				t.Fatal("refusal", e)
			}
			if g.dials.Load() != tc.dials {
				t.Fatal("dials", g.dials.Load())
			}
		})
	}
}

// Concurrent repairs: one exchange at a time per machine, the rest ErrBusy,
// and every answer is bound. Run with -race.
func TestFileStreamRepairConcurrentRace(t *testing.T) {
	g := &repairGuest{answer: answerWith(guestfilestream.RepairReport{Version: 1}), hold: make(chan struct{})}
	m, op, sha := repairManager(t, g)
	in := FileStreamRepairRequest{OperationID: op, CommandSHA256: sha, Repair: guestfilestream.RepairRequest{Version: guestfilestream.RepairVersion}}
	var wg sync.WaitGroup
	var ok, busy atomic.Int32
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, e := m.FileStreamRepair(context.Background(), in)
			switch {
			case e == nil:
				ok.Add(1)
			case errors.Is(e, ErrBusy):
				busy.Add(1)
			default:
				t.Error(e)
			}
		}()
	}
	for g.dials.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	close(g.hold)
	wg.Wait()
	if ok.Load() < 1 || ok.Load()+busy.Load() != 8 || int32(g.dials.Load()) != ok.Load() {
		t.Fatal("ok", ok.Load(), "busy", busy.Load(), "dials", g.dials.Load())
	}
}

func TestFileStreamRepairFleetRoutesByExactStart(t *testing.T) {
	f := &PersistentFleet{}
	if _, e := f.FileStreamRepair(context.Background(), FileStreamRepairRequest{OperationID: "x", CommandSHA256: strings.Repeat("b", 64), Repair: guestfilestream.RepairRequest{Version: 1}}); !errors.Is(e, ErrInvalid) {
		t.Fatal("invalid operation routed", e)
	}
}
