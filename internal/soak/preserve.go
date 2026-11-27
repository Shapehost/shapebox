package soak

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// PreservedFile is the recovery record written when preserve_on_failure is
// set and an action fails. It carries platform machine IDs for the recovery
// step, so it is 0600 and is not quoted into reports (cite the label).
const PreservedFile = "preserved.json"

// KeptMachine is one machine the harness left untouched after the first
// failure: no further workload action, no drain resume, no drain delete.
type KeptMachine struct {
	MachineID string `json:"machine_id"`
	Label     string `json:"label"`
	// State is the last state the harness observed for the machine.
	State string `json:"state"`
	// LastSuccess is the machine's last successful event before the failure,
	// nil when none succeeded (for example a create that never became running).
	LastSuccess *Event `json:"last_success"`
	// Snapshots are harness snapshots of this machine, also left in place.
	Snapshots []string `json:"snapshots,omitempty"`
}

// Preserved is the content of preserved.json.
type Preserved struct {
	RunID string `json:"run_id"`
	// Written is when this version of the record was written. The record is
	// written at the first failure and rewritten once the drain has finished.
	Written time.Time `json:"written"`
	// DrainFinished is false in the record written at the failure and true in
	// the final one. A false value after the run means the harness died before
	// finishing the drain of the other machines.
	DrainFinished bool `json:"drain_finished"`
	// Failure is the first failed event of the run.
	Failure Event `json:"failure"`
	// Kept lists the machines the first failure involved; empty when the
	// failed action had no machine (a create the API refused).
	Kept []KeptMachine `json:"kept"`
}

// syncFile is replaceable in tests to prove an interrupted write leaves the
// previous record intact.
var syncFile = func(f *os.File) error { return f.Sync() }

// writeFileAtomic replaces dir/name with b through a synced temporary file in
// the same directory and a rename, so a reader sees the old or the new
// record, never a partial one.
func writeFileAtomic(dir, name string, b []byte) (err error) {
	f, err := os.CreateTemp(dir, "."+name+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			os.Remove(tmp)
		}
	}()
	if err = f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err = f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err = syncFile(f); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		return err
	}
	if d, derr := os.Open(dir); derr == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

// preserve records the first failed event when preserve_on_failure is set:
// it marks the event's machine kept, ends the steady phase and writes the
// recovery record. Later failures change nothing.
func (r *Runner) preserve(ev Event, m *fleetMachine) {
	r.keepMu.Lock()
	defer r.keepMu.Unlock()
	if r.preserved != nil {
		return
	}
	p := &Preserved{RunID: r.info.RunID, Failure: ev, Kept: []KeptMachine{}}
	if m != nil {
		r.fleet.mu.Lock()
		m.kept = true
		r.fleet.mu.Unlock()
		p.Kept = append(p.Kept, KeptMachine{MachineID: m.id, Label: m.label})
	}
	r.preserved = p
	if r.stopSteady != nil {
		r.stopSteady()
	}
	r.preserveErr = r.writePreservedLocked(false)
}

// writePreservedLocked refreshes the kept machines' state, last success and
// snapshots from the fleet and writes the record. keepMu must be held.
func (r *Runner) writePreservedLocked(final bool) error {
	p := r.preserved
	r.fleet.mu.Lock()
	for i := range p.Kept {
		k := &p.Kept[i]
		if m := r.fleet.machines[k.MachineID]; m != nil {
			k.State = m.state
			k.LastSuccess = m.lastOK
		}
		k.Snapshots = k.Snapshots[:0]
		for sid, owner := range r.fleet.snapshots {
			if owner == k.MachineID {
				k.Snapshots = append(k.Snapshots, sid)
			}
		}
		sort.Strings(k.Snapshots)
	}
	r.fleet.mu.Unlock()
	p.Written, p.DrainFinished = time.Now().UTC(), final
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(r.Cfg.OutputDirectory, PreservedFile, append(b, '\n'))
}

// finishPreserved rewrites the record after the drain. It returns the first
// write error of the run, if any write failed.
func (r *Runner) finishPreserved() error {
	r.keepMu.Lock()
	defer r.keepMu.Unlock()
	if r.preserved == nil {
		return nil
	}
	err := r.writePreservedLocked(true)
	if r.preserveErr != nil {
		return r.preserveErr
	}
	return err
}

// keptLabels returns the labels of kept machines, sorted.
func (r *Runner) keptLabels() []string {
	r.keepMu.Lock()
	defer r.keepMu.Unlock()
	if r.preserved == nil {
		return nil
	}
	out := []string{}
	for _, k := range r.preserved.Kept {
		out = append(out, k.Label)
	}
	sort.Strings(out)
	return out
}

// ReadPreserved loads preserved.json from a run directory.
func ReadPreserved(dir string) (Preserved, error) {
	var p Preserved
	b, err := os.ReadFile(filepath.Join(dir, PreservedFile))
	if err != nil {
		return p, err
	}
	return p, json.Unmarshal(b, &p)
}
