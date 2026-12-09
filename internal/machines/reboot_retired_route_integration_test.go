//go:build integration

package machines

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// Fleet route retention (docs/fleet-route-retention.md R15, §6): the control
// plane needs exactly one Route node for every incarnation it knows. A later
// node release retires a dead non-owner route by moving it to
// fleet/<owner>/retired-routes/<op>.json, so the shared graph validator this
// release ships must accept that node, and the T1 midpoint (live route plus a
// route-copy), before any node retires a route. CP code is unchanged.

// retiredRouteCP is a registrable root whose one machine has two incarnations
// on the old generation: its owner start (stopped) and a restart. It returns
// the input with only the owner route in the graph, and the restart's route.
type retiredRouteCP struct {
	s       *Store
	ctx     context.Context
	input   RebootRegistration
	owner   string
	restart hostruntime.RecoveryFleetRoute
}

func newRetiredRouteCP(t *testing.T) *retiredRouteCP {
	t.Helper()
	s, db, ctx, cert, start, input := rebootCPFixture(t)
	machine, op := start.MachineID, start.OperationID
	stop, _, e := s.Stop(ctx, "operator", execProject, machine, "retired-route-stop")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizeStop(ctx, cert, op, start.SHA256()); e != nil {
		t.Fatal("stop authority", e)
	}
	var raw []byte
	if e = db.QueryRowContext(ctx, `SELECT report FROM machine_runtime_observations WHERE operation_id=$1`, op).Scan(&raw); e != nil {
		t.Fatal(e)
	}
	var observed RuntimeObservation
	if e = json.Unmarshal(raw, &observed); e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	code := 0
	observed.ReportKey = strings.Repeat("9", 32)
	observed.ObservedAt = now
	observed.Status.State = "stopped"
	observed.Status.StoppedAt = &now
	observed.Status.Evidence.CleanupVerified = true
	observed.Status.Shutdown = &hostruntime.ShutdownEvidence{Version: 1, StopOperationID: stop.OperationID, StartOperationID: op, StartCommandSHA256: start.SHA256(), GuestBootID: observed.Status.GuestBootID, ProcessExited: true, ExitCode: &code, Outcome: "unconfirmed_exit"}
	if _, _, e = s.ObserveRuntime(ctx, cert, observed); e != nil {
		t.Fatal("stopped observation", e)
	}
	if _, _, e = s.CompleteStop(ctx, cert, StopResult{StopOperationID: stop.OperationID, CommandSHA256: start.SHA256(), Status: observed.Status}); e != nil {
		t.Fatal("stop completion", e)
	}
	m, _, e := s.Start(ctx, "operator", execProject, machine, "retired-route-restart")
	if e != nil || m.Generation != 2 {
		t.Fatal("restart", m, e)
	}
	next, e := s.NextCommand(ctx, cert)
	if e != nil || next == nil || next.PreviousOperationID != op || next.DiskOwnerOperationID != op || next.Generation != 2 {
		t.Fatal("restart command", next, e)
	}
	if _, e = s.AckCommand(ctx, cert, next.OperationID, next.SHA256()); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.ObserveRuntime(ctx, cert, runtimeReport(*next, "running", true)); e != nil {
		t.Fatal("restart running", e)
	}
	var owner *hostruntime.RecoveryFleetRoute
	for _, n := range input.Graph.Nodes {
		if n.Route != nil && n.Route.OperationID == op {
			owner = n.Route
		}
	}
	if owner == nil {
		t.Fatal("owner route missing from fixture graph")
	}
	restart := *owner
	restart.OperationID = next.OperationID
	restart.CommandSHA256 = next.SHA256()
	return &retiredRouteCP{s: s, ctx: ctx, input: input, owner: op, restart: restart}
}

func (f *retiredRouteCP) livePath() string { return "fleet/" + f.restart.OperationID + ".json" }
func (f *retiredRouteCP) retiredPath() string {
	return "fleet/" + f.owner + "/" + hostruntime.FleetRetiredRouteFamily + "/" + f.restart.OperationID + ".json"
}

// routeNode is the restart's route node at path.
func (f *retiredRouteCP) routeNode(path string, inode uint64) hostruntime.RecoveryGraphNode {
	route := f.restart
	return hostruntime.RecoveryGraphNode{Kind: "fleet", OwnerOperationID: f.owner, Route: &route, Path: path, Identity: hostruntime.ObjectIdentity{Device: 1, Inode: inode}, Mode: 0600, Links: 1, Size: 300, ContentSHA256: strings.Repeat("b", 64)}
}

// register sorts the graph, rebinds the registration and registers it.
func (f *retiredRouteCP) register(nodes []hostruntime.RecoveryGraphNode, edges []hostruntime.RecoveryGraphEdge) error {
	in := f.input
	g := in.Graph
	g.Nodes = append(append([]hostruntime.RecoveryGraphNode{}, g.Nodes...), nodes...)
	g.Edges = append(append([]hostruntime.RecoveryGraphEdge{}, g.Edges...), edges...)
	sort.Slice(g.Nodes, func(i, j int) bool {
		a, b := g.Nodes[i], g.Nodes[j]
		return a.Kind+"\x00"+a.OwnerOperationID+"\x00"+a.Path < b.Kind+"\x00"+b.OwnerOperationID+"\x00"+b.Path
	})
	sort.Slice(g.Edges, func(i, j int) bool {
		a, b := g.Edges[i], g.Edges[j]
		return a.Kind+"\x00"+a.From+"\x00"+a.To < b.Kind+"\x00"+b.From+"\x00"+b.To
	})
	in.Graph = g
	in.Registration.GraphSHA256 = g.SHA256()
	return f.s.RegisterRebootRoot(f.ctx, "admin", in)
}

func TestRebootRegistrationAcceptsRetiredRouteNodes(t *testing.T) {
	t.Run("T0-live", func(t *testing.T) {
		f := newRetiredRouteCP(t)
		if e := f.register([]hostruntime.RecoveryGraphNode{f.routeNode(f.livePath(), 40)}, nil); e != nil {
			t.Fatal("live restart route refused", e)
		}
	})
	t.Run("T1-live-and-copy", func(t *testing.T) {
		f := newRetiredRouteCP(t)
		live := f.routeNode(f.livePath(), 40)
		copyNode := live
		copyNode.Kind = "route-copy"
		copyNode.Route = nil
		copyNode.Path = f.retiredPath()
		copyNode.Identity.Inode = 41
		edge := hostruntime.RecoveryGraphEdge{Kind: "command_parent", From: copyNode.Path, To: live.Path}
		if e := f.register([]hostruntime.RecoveryGraphNode{live, copyNode}, []hostruntime.RecoveryGraphEdge{edge}); e != nil {
			t.Fatal("T1 midpoint refused", e)
		}
	})
	t.Run("T2-retired", func(t *testing.T) {
		f := newRetiredRouteCP(t)
		if e := f.register([]hostruntime.RecoveryGraphNode{f.routeNode(f.retiredPath(), 40)}, nil); e != nil {
			t.Fatal("retired restart route refused", e)
		}
	})
}

func TestRebootRegistrationRefusesUnsafeRetiredRouteGraphs(t *testing.T) {
	t.Run("two-route-nodes", func(t *testing.T) {
		f := newRetiredRouteCP(t)
		e := f.register([]hostruntime.RecoveryGraphNode{f.routeNode(f.livePath(), 40), f.routeNode(f.retiredPath(), 41)}, nil)
		if !errors.Is(e, ErrInvalid) && !errors.Is(e, ErrConflict) {
			t.Fatal("two Route nodes for one operation accepted", e)
		}
	})
	t.Run("copy-differs-from-live", func(t *testing.T) {
		f := newRetiredRouteCP(t)
		live := f.routeNode(f.livePath(), 40)
		copyNode := live
		copyNode.Kind = "route-copy"
		copyNode.Route = nil
		copyNode.Path = f.retiredPath()
		copyNode.Identity.Inode = 41
		copyNode.ContentSHA256 = strings.Repeat("c", 64)
		edge := hostruntime.RecoveryGraphEdge{Kind: "command_parent", From: copyNode.Path, To: live.Path}
		if e := f.register([]hostruntime.RecoveryGraphNode{live, copyNode}, []hostruntime.RecoveryGraphEdge{edge}); !errors.Is(e, ErrInvalid) && !errors.Is(e, ErrConflict) {
			t.Fatal("route copy differing from its live twin accepted", e)
		}
	})
	t.Run("owner-route-retired", func(t *testing.T) {
		f := newRetiredRouteCP(t)
		for i, n := range f.input.Graph.Nodes {
			if n.Route != nil && n.Route.OperationID == f.owner {
				n.Path = "fleet/" + f.owner + "/" + hostruntime.FleetRetiredRouteFamily + "/" + f.owner + ".json"
				f.input.Graph.Nodes[i] = n
			}
		}
		e := f.register([]hostruntime.RecoveryGraphNode{f.routeNode(f.livePath(), 40)}, nil)
		if !errors.Is(e, ErrInvalid) && !errors.Is(e, ErrConflict) {
			t.Fatal("owner route at a retired path accepted", e)
		}
	})
	t.Run("plain-deletion", func(t *testing.T) {
		f := newRetiredRouteCP(t)
		if e := f.register(nil, nil); !errors.Is(e, ErrConflict) {
			t.Fatal("incarnation without a route registered", e)
		}
	})
}
