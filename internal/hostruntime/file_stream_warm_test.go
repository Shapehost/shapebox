package hostruntime

import (
	"context"
	"fmt"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/guestfilestreambridge"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func warmGraphFixture(t *testing.T) (guestfilestream.WarmCleanup, checkpointProjection, string) {
	t.Helper()
	s, m, r := checkpointCommandFixture()
	r.ProfileSHA256 = s.Source.ProfileSHA256
	exit := checkpoint.ExitProof{Runtime: checkpointRuntimeFixture(s.Source.StartOperationID, s.Source.StartCommandSHA256, s.Compatibility.HostBootID), ReceiptSHA256: strings.Repeat("c", 64), ExitedAt: r.IssuedAt}
	sr := SuspendResult{Version: 1, Command: s, Manifest: m, SourceExit: exit, CompletedAt: r.IssuedAt}
	status := PersistentStatus{Version: 1, Scope: "persistent_linux_runtime", OperationID: r.Identity.OperationID, CommandSHA256: r.SHA256(), ProfileSHA256: r.ProfileSHA256, State: "running", NetworkMode: m.Source.NetworkMode, GuestBootID: m.Source.GuestBootID, RuntimeProfile: &m.Resources, RuntimeProfileSHA256: m.Resources.SHA256(), StartedAt: r.IssuedAt.Add(time.Second)}
	status.Evidence = observationFixture().Evidence
	rr := ResumeResult{Version: 1, Command: r, Status: status, Runtime: checkpointRuntimeFixture(r.Identity.OperationID, r.SHA256(), r.CurrentCompatibility.HostBootID), CompletedAt: status.StartedAt}
	if !rr.ValidFor(r) || !sr.ValidFor(s) {
		t.Fatal("invalid fixture")
	}
	ri := r.ResumeIdentity()
	owner := checkpoint.Ownership{Phase: "resume_running", SourceExit: &exit, Resume: &ri, Runtime: &rr.Runtime}
	g := checkpointProjection{present: true, suspends: map[string]SuspendCommand{s.Source.SuspendOperationID: s}, suspended: map[string]SuspendResult{s.Source.SuspendOperationID: sr}, resumes: map[string]ResumeCommand{ri.OperationID: r}, resumed: map[string]ResumeResult{ri.OperationID: rr}, owners: map[string]checkpoint.Ownership{s.Source.SuspendOperationID: owner}}
	epoch := strings.Repeat("e", 32)
	c := guestfilestream.Command{Version: 2, Runtime: warmSource(s.Source, epoch), TransferID: strings.Repeat("1", 32), Action: "get", Name: "owned.bin", MaxBytes: 1024, IssuedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(time.Minute)}
	target := warmTarget(r, epoch)
	w := guestfilestream.WarmCleanup{Version: 1, Command: c, Target: target, Chain: []guestfilestream.WarmCleanupHop{{Source: c.Runtime, Target: target, CheckpointID: m.CheckpointID, ManifestSHA256: m.SHA256()}}}
	if w.Validate() != nil {
		t.Fatal("invalid envelope")
	}
	return w, g, s.Source.DiskOwnerOperationID
}
func TestWarmCleanupRequiresCompleteExactLineage(t *testing.T) {
	w, g, owner := warmGraphFixture(t)
	if e := validateWarmGraph(w, g, owner); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"missing completion", "wrong pin", "wrong owner", "exited target", "missing source exit", "fork", "cold ancestry"} {
		t.Run(name, func(t *testing.T) {
			w, g, owner := warmGraphFixture(t)
			id := w.Chain[0].Target.StartOperationID
			sid := g.resumes[id].Manifest.Source.SuspendOperationID
			switch name {
			case "missing completion":
				delete(g.resumed, id)
			case "wrong pin":
				w.Chain[0].ManifestSHA256 = strings.Repeat("9", 64)
			case "wrong owner":
				owner = strings.Repeat("8", 32)
			case "exited target":
				o := g.owners[sid]
				o.ResumeExit = &checkpoint.ExitProof{}
				g.owners[sid] = o
			case "missing source exit":
				o := g.owners[sid]
				o.SourceExit = nil
				g.owners[sid] = o
			case "fork":
				g.resumes[strings.Repeat("7", 32)] = g.resumes[id]
			case "cold ancestry":
				owner = strings.Repeat("6", 32)
			}
			if validateWarmGraph(w, g, owner) == nil {
				t.Fatal("unsafe lineage accepted")
			}
		})
	}
}
func TestWarmCleanupDoesNotCancelCurrentTransfer(t *testing.T) {
	w, _, owner := warmGraphFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	lock, e := os.CreateTemp(t.TempDir(), "lock")
	if e != nil {
		t.Fatal(e)
	}
	defer lock.Close()
	m := &PersistentManager{ctx: ctx, lock: lock, session: &checkpointFenceBackend{}, active: PersistentStatus{State: "running", OperationID: w.Target.StartOperationID, CommandSHA256: w.Target.StartCommandSHA256, GuestBootID: w.Target.GuestBootID}, fileStreamCall: &fileStreamCall{done: make(chan struct{}), cancel: func() { t.Fatal("current work canceled") }}}
	if _, e := m.fileStreamWarmCleanup(ctx, "release", w, executiongrant.Grant{}, "", owner); e != ErrBusy {
		t.Fatal(e)
	}
	// A completed stream must not permanently block historical cleanup. The
	// separate active control call still refuses without being canceled.
	done := make(chan struct{})
	m.fileStream = &fileStreamConn{desktopConn: &desktopConn{done: done}}
	if _, e := m.fileStreamWarmCleanup(ctx, "release", w, executiongrant.Grant{}, "", owner); e != ErrBusy || m.fileStream == nil {
		t.Fatal("live stream was changed", e)
	}
	close(done)
	if _, e := m.fileStreamWarmCleanup(ctx, "release", w, executiongrant.Grant{}, "", owner); e != ErrBusy || m.fileStream != nil {
		t.Fatal("completed stream retained", e)
	}
}

func TestWarmCleanupTwoCyclesAndExactIntermediateExit(t *testing.T) {
	w, g, owner := warmGraphFixture(t)
	prior := g.resumed[w.Target.StartOperationID]
	s := prior.Command.Manifest.Source
	s.StartOperationID = w.Target.StartOperationID
	s.StartCommandSHA256 = w.Target.StartCommandSHA256
	s.Generation = w.Target.MachineGeneration
	s.AssignmentID = w.Target.AssignmentID
	s.AssignmentEpoch = 1
	s.SuspendOperationID = strings.Repeat("2", 32)
	s.SuspendCommandSHA256 = ""
	suspend := SuspendCommand{Version: 1, CheckpointID: strings.Repeat("3", 32), Source: s, Compatibility: prior.Command.CurrentCompatibility, Resources: prior.Command.Manifest.Resources, IssuedAt: prior.CompletedAt.Add(time.Second)}
	manifest := prior.Command.Manifest
	manifest.CheckpointID = suspend.CheckpointID
	manifest.Source = suspend.ManifestSource()
	manifest.CreatedAt = suspend.IssuedAt.Add(time.Second)
	proof := checkpoint.ExitProof{Runtime: prior.Runtime, ReceiptSHA256: strings.Repeat("4", 64), ExitedAt: manifest.CreatedAt.Add(time.Second)}
	suspended := SuspendResult{Version: 1, Command: suspend, Manifest: manifest, SourceExit: proof, CompletedAt: proof.ExitedAt}
	r := prior.Command
	r.Manifest = manifest
	r.ManifestSHA256 = manifest.SHA256()
	r.Identity.OperationID = strings.Repeat("5", 32)
	r.Identity.AssignmentID = strings.Repeat("6", 32)
	r.Identity.MachineGeneration = 3
	r.IssuedAt = proof.ExitedAt.Add(time.Second)
	result := prior
	result.Command = r
	result.Status.OperationID = r.Identity.OperationID
	result.Status.CommandSHA256 = r.SHA256()
	result.Status.StartedAt = r.IssuedAt.Add(time.Second)
	result.Runtime = checkpointRuntimeFixture(r.Identity.OperationID, r.SHA256(), r.CurrentCompatibility.HostBootID)
	result.CompletedAt = result.Status.StartedAt
	if !result.ValidFor(r) || !suspended.ValidFor(suspend) {
		t.Fatal("second fixture invalid")
	}
	firstID := prior.Command.Manifest.Source.SuspendOperationID
	o := g.owners[firstID]
	o.Phase = "resume_exited"
	o.ResumeExit = &proof
	g.owners[firstID] = o
	g.exited = map[string]checkpoint.ExitProof{prior.Runtime.OperationID: proof}
	id := suspend.Source.SuspendOperationID
	ri := r.ResumeIdentity()
	g.suspends[id] = suspend
	g.suspended[id] = suspended
	g.resumes[r.Identity.OperationID] = r
	g.resumed[r.Identity.OperationID] = result
	g.owners[id] = checkpoint.Ownership{Phase: "resume_running", SourceExit: &proof, Resume: &ri, Runtime: &result.Runtime}
	target := warmTarget(r, w.Command.AgentEpoch)
	w.Chain = append(w.Chain, guestfilestream.WarmCleanupHop{Source: w.Target, Target: target, CheckpointID: manifest.CheckpointID, ManifestSHA256: manifest.SHA256()})
	w.Target = target
	if e := validateWarmGraph(w, g, owner); e != nil {
		t.Fatal(e)
	}
	changed := proof
	changed.ReceiptSHA256 = strings.Repeat("7", 64)
	g.exited[prior.Runtime.OperationID] = changed
	if validateWarmGraph(w, g, owner) == nil {
		t.Fatal("intermediate exit substitution accepted")
	}
}

type warmWireBackend struct {
	t            *testing.T
	w            guestfilestream.WarmCleanup
	changedEpoch bool
	calls        int
	done         chan struct{}
}

func (b *warmWireBackend) FileStreamDial(ctx context.Context) (net.Conn, error) {
	client, server := net.Pipe()
	b.calls++
	number := b.calls
	go func() {
		defer server.Close()
		defer func() { b.done <- struct{}{} }()
		var q guestfilestreambridge.Request
		if e := guestfilestream.ReadMetadata(server, &q); e != nil {
			b.t.Error(e)
			return
		}
		hash, _ := q.SHA256()
		r := guestfilestreambridge.Response{Version: 2, RequestSHA256: hash, Accepted: true}
		if number == 1 {
			if q.Operation != "discover" || q.Discovery.StartOperationID != b.w.Target.StartOperationID {
				b.t.Error("wrong discovery")
			}
			h, _ := q.Discovery.SHA256()
			r.Discovery = &guestfilestream.DiscoveryResult{Version: 2, Discovery: *q.Discovery, RequestSHA256: h, GuestBootID: b.w.Target.GuestBootID, AgentEpoch: b.w.Target.AgentEpoch}
			if b.changedEpoch {
				r.Discovery.AgentEpoch = strings.Repeat("9", 32)
			}
		} else {
			if q.Operation != "release" || q.Command == nil || *q.Command != b.w.Command {
				b.t.Error("original command rewritten")
			}
			h, _ := b.w.Command.SHA256()
			r.Status = &guestfilestream.Status{Command: b.w.Command, State: "released", Receipt: &guestfilestream.Receipt{Version: 2, TransferID: b.w.Command.TransferID, CommandSHA256: h, State: "released", CompletedAt: time.Now().UTC()}}
		}
		if e := guestfilestream.WriteMetadata(server, r); e != nil {
			b.t.Error(e)
		}
	}()
	return client, nil
}
func TestWarmCleanupGuestEpochBeforeUnchangedHistoricalRelease(t *testing.T) {
	for _, changed := range []bool{false, true} {
		t.Run(fmt.Sprint(changed), func(t *testing.T) {
			w, _, _ := warmGraphFixture(t)
			key, e := executiongrant.GenerateKey()
			if e != nil {
				t.Fatal(e)
			}
			s, e := executiongrant.NewSigner(key)
			if e != nil {
				t.Fatal(e)
			}
			g, e := s.SignFileStreamWarm(executiongrant.FileStreamWarmReleaseScope, w, time.Now().UTC(), time.Now().UTC().Add(20*time.Second))
			if e != nil {
				t.Fatal(e)
			}
			b := &warmWireBackend{t: t, w: w, changedEpoch: changed, done: make(chan struct{}, 2)}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			r, e := exchangeWarmCleanup(ctx, ctx, b, "release", w, g, s.PublicKey())
			if changed {
				if e == nil || b.calls != 1 {
					t.Fatal("changed epoch reached release", e, b.calls)
				}
			} else if e != nil || !r.ValidFor(w.Command) || b.calls != 2 {
				t.Fatal(e, b.calls)
			}
			for n := 0; n < b.calls; n++ {
				select {
				case <-b.done:
				case <-ctx.Done():
					t.Fatal("wire goroutine not joined")
				}
			}
		})
	}
}
