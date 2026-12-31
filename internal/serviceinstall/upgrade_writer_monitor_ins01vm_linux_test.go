//go:build linux && integration && ins01vm && ins01cycle && ins01writer

package serviceinstall

import (
	"context"
	"testing"
)

func TestINS01WriterMonitor(t *testing.T) {
	live := runningUpgradeUnits{
		bootID:       "e6f79801-3ef4-4ea6-9f48-3733b55a10a6",
		cgroupDevice: 4, cgroupInode: 5, nodeInode: 6, supervisorInode: 7,
	}
	for i, p := range []*upgradeHelperProcess{&live.process, &live.nodeProcess} {
		*p = upgradeHelperProcess{pid: 42 + i, start: 219, digest: ins01CycleAgent, executable: upgradeJournalStamp{Ino: 48, Size: 4096}}
	}
	for i, u := range []*upgradeUnitObservation{&live.helper, &live.node} {
		u.MainPID = 42 + i
		u.invocation = "39f161aea1914c3794a377bfd2ccaf33"
		u.started = 1
		u.changed = 2
	}
	alive := true
	worker := func() bool { return alive }
	w := new(ins01InstalledWriter)
	if w.watch(live, nil) || w.watch(live, func() bool { return false }) || w.watch(runningUpgradeUnits{}, worker) {
		t.Fatal("accepted missing worker lock or process identity")
	}
	for name, change := range map[string]func(*runningUpgradeUnits){
		"node-pid":   func(o *runningUpgradeUnits) { o.node.MainPID++ },
		"helper-pid": func(o *runningUpgradeUnits) { o.helper.MainPID++ },
		"same-pid":   func(o *runningUpgradeUnits) { o.nodeProcess.pid = o.process.pid; o.node.MainPID = o.helper.MainPID },
		"boot":       func(o *runningUpgradeUnits) { o.bootID = "" },
		"invocation": func(o *runningUpgradeUnits) { o.helper.invocation = "" },
		"start":      func(o *runningUpgradeUnits) { o.nodeProcess.start = 0 },
		"digest":     func(o *runningUpgradeUnits) { o.process.digest = "" },
		"binary":     func(o *runningUpgradeUnits) { o.process.executable.Ino++ },
		"group":      func(o *runningUpgradeUnits) { o.supervisorInode = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			changed := live
			change(&changed)
			if w.watch(changed, worker) {
				t.Fatal("accepted incomplete or inconsistent process pins")
			}
		})
	}
	if !w.watch(live, worker) || w.watch(live, worker) || w.monitor.live != live {
		t.Fatal("lost original worker binding")
	}
	ctx, stop := context.WithCancel(t.Context())
	stop()
	if _, err := w.monitor.observe(ctx, Plan{}, ins01CycleAgent); err != ErrRecoveryRequired || ins01WriterProcess(ctx, live.process, 0, "") {
		t.Fatal("accepted canceled worker")
	}
	alive = false
	if _, err := w.monitor.observe(t.Context(), Plan{}, ins01CycleAgent); err != ErrRecoveryRequired ||
		w.monitor.sample(t.Context(), nil, writerJournalSource{}, Plan{}) {
		t.Fatal("accepted expired lock or absent reservation")
	}
}
