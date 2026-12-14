package hostruntime

import (
	"strings"
	"testing"
	"time"
)

func TestTeardownRestartedForkRegistrationFence(t *testing.T) {
	owner, head := strings.Repeat("a", 32), strings.Repeat("b", 32)
	g := RecoveryGraph{Nodes: []RecoveryGraphNode{
		{OwnerOperationID: owner, Restore: &RecoveryRestoreBinding{OperationID: owner}},
		{OwnerOperationID: owner, Path: RebootDeletedOwnerRecordPath(owner, head, "receipt")},
	}}
	if !g.hasTeardownOnlyHistory() {
		t.Fatal("registration overlooked the restarted head")
	}
	g.Nodes[1].Path = RebootDeletedOwnerRecordPath(head, head, "receipt")
	g.Nodes[1].OwnerOperationID = head
	if g.hasTeardownOnlyHistory() {
		t.Fatal("unrelated owner blocked registration")
	}
}

func TestTeardownForkRestartBinding(t *testing.T) {
	owner, head := strings.Repeat("a", 32), strings.Repeat("b", 32)
	original := RecoveryFleetRoute{Version: 1, Owner: owner, OperationID: owner, CommandSHA256: snapshotHash(owner), RestoreManifestSHA256: snapshotHash("manifest"), RuntimeUID: 65536}
	route := original
	route.OperationID, route.CommandSHA256, route.RestoreManifestSHA256 = head, snapshotHash(head), ""
	at := time.Now().UTC()
	stopped := PersistentStatus{OperationID: owner, StoppedAt: &at}
	running := PersistentStatus{OperationID: head, StartedAt: at.Add(2 * time.Second)}
	from := PersistentOwnership{RootDisk: ObjectIdentity{1, 1}, DataDisk: ObjectIdentity{1, 2}, RootSize: 10, DataSize: 20}
	to := PersistentOwnership{RootDisk: ObjectIdentity{1, 3}, DataDisk: ObjectIdentity{1, 4}, RootSize: 10, DataSize: 20, PreparedAtUTC: running.StartedAt}
	r := restartRecord{Spec: RestartSpec{Generation: 2, OperationID: head, CommandSHA256: route.CommandSHA256, PreviousOperationID: owner, PreviousCommandSHA256: original.CommandSHA256, DiskOwnerOperationID: owner}, PreparedAt: at.Add(time.Second)}
	if !validForkRestart(r, 1, original, route, from, to, stopped, running) {
		t.Fatal("refused complete handoff")
	}
	for name, damage := range map[string]func(*restartRecord, *RecoveryFleetRoute, *PersistentOwnership){
		"wrong generation": func(r *restartRecord, _ *RecoveryFleetRoute, _ *PersistentOwnership) { r.Spec.Generation++ },
		"early handoff": func(r *restartRecord, _ *RecoveryFleetRoute, _ *PersistentOwnership) {
			r.PreparedAt = at.Add(-time.Second)
		},
		"late handoff": func(r *restartRecord, _ *RecoveryFleetRoute, _ *PersistentOwnership) {
			r.PreparedAt = running.StartedAt.Add(time.Second)
		},
		"wrong uid": func(_ *restartRecord, v *RecoveryFleetRoute, _ *PersistentOwnership) { v.RuntimeUID++ },
		"second restore": func(_ *restartRecord, v *RecoveryFleetRoute, _ *PersistentOwnership) {
			v.RestoreManifestSHA256 = original.RestoreManifestSHA256
		},
		"foreign device":    func(_ *restartRecord, _ *RecoveryFleetRoute, p *PersistentOwnership) { p.RootDisk.Device++ },
		"predecessor alias": func(_ *restartRecord, _ *RecoveryFleetRoute, p *PersistentOwnership) { p.DataDisk = from.RootDisk },
		"size mismatch":     func(_ *restartRecord, _ *RecoveryFleetRoute, p *PersistentOwnership) { p.DataSize++ },
		"wrong runtime profile": func(_ *restartRecord, _ *RecoveryFleetRoute, p *PersistentOwnership) {
			p.RuntimeProfileSHA256 = snapshotHash("other")
		},
		"early preparation": func(_ *restartRecord, _ *RecoveryFleetRoute, p *PersistentOwnership) { p.PreparedAtUTC = at },
	} {
		t.Run(name, func(t *testing.T) {
			record, current, next := r, route, to
			damage(&record, &current, &next)
			if validForkRestart(record, 1, original, current, from, next, stopped, running) {
				t.Fatal("accepted inconsistent restart")
			}
		})
	}
}

func TestTeardownForkLaunchWindow(t *testing.T) {
	start := time.Now().UTC()
	end := start.Add(time.Minute)
	stop := PersistentStatus{StartedAt: start, StoppedAt: &end}
	for _, tc := range []struct {
		name               string
		prepared, launched time.Time
		want               bool
	}{
		{"ties", start, end, true},
		{"early preparation", start.Add(-time.Second), start, false},
		{"launch before preparation", end, start, false},
		{"launch after stop", start, end.Add(time.Nanosecond), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if forkLaunchWithinStop(PersistentOwnership{PreparedAtUTC: tc.prepared}, LaunchedOwnership{LaunchedAt: tc.launched}, stop) != tc.want {
				t.Fatal("wrong launch window verdict")
			}
		})
	}
}
