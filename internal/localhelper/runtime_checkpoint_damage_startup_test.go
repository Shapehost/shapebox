package localhelper

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

type startupManagerFake struct {
	runtimeFake
	r                hostruntime.CheckpointDamageRecoveryResult
	lookups, manages atomic.Int32
	missing, changed bool
}

func (m *startupManagerFake) LookupDamageStartup(context.Context, hostruntime.DamageStartupRef) (hostruntime.CheckpointDamageRecoveryResult, error) {
	m.lookups.Add(1)
	if m.missing {
		return hostruntime.CheckpointDamageRecoveryResult{}, hostruntime.ErrRecoveryRequired
	}
	return m.r, nil
}
func (m *startupManagerFake) ManageDamageStartup(_ context.Context, r hostruntime.CheckpointDamageRecoveryResult) (hostruntime.PersistentStatus, error) {
	m.manages.Add(1)
	if r.SHA256() != m.r.SHA256() {
		return hostruntime.PersistentStatus{}, hostruntime.ErrRecoveryRequired
	}
	s := m.r.Status
	if m.changed {
		s.Evidence.RuntimeUID++
	}
	return s, nil
}

func TestDamageStartupTransport(t *testing.T) {
	in := helperDamageStopRequest(t, sec15Signer(t))
	r := in.Startup
	q := hostruntime.DamageStartupRef{OperationID: r.Status.OperationID, CommandSHA256: r.Status.CommandSHA256}
	node := in.Grant.Payload.NodeID
	m := &startupManagerFake{r: r}
	h := &runtimeHandler{manager: m, trust: RuntimeTrust{NodeID: node}}
	lookup, manage := checkpointPrefix+"damage-startup-lookup", checkpointPrefix+"damage-startup-manage"
	check := func(path string, body any, code int) []byte {
		t.Helper()
		w := sec15Post(h, path, body)
		if w.Code != code || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal(path, w.Code, code)
		}
		return w.Body.Bytes()
	}
	var got hostruntime.CheckpointDamageRecoveryResult
	if json.Unmarshal(check(lookup, q, 200), &got) != nil || got.SHA256() != r.SHA256() || m.manages.Load() != 0 {
		t.Fatal("lookup transferred or changed startup")
	}
	check(lookup+"?", q, 400)
	check(lookup, map[string]any{"operation_id": q.OperationID, "command_sha256": q.CommandSHA256, "launch": true}, 400)
	h.historicalGeneration = "historical"
	check(lookup, q, 403)
	check(manage, r, 403)
	h.historicalGeneration = ""
	h.trust.NodeID = "other"
	check(manage, r, 403)
	check(lookup, q, 409)
	h.trust.NodeID = node
	other := q
	other.CommandSHA256 = strings.Repeat("e", 64)
	check(lookup, other, 409)
	if m.lookups.Load() != 3 || m.manages.Load() != 0 {
		t.Fatal("unexpected manager call")
	}
	changed := r
	changed.Runtime.PID++
	check(manage, changed, 409)
	m.changed = true
	check(manage, r, 409)
	m.changed = false
	var ack damageStartupAck
	if json.Unmarshal(check(manage, r, 200), &ack) != nil || ack.ResultSHA256 != r.SHA256() {
		t.Fatal("handoff digest")
	}
	h.manager = &runtimeFake{}
	check(lookup, q, 409)
	check(manage, r, 409)
}
