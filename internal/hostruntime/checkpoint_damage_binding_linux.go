//go:build linux

package hostruntime

import (
	"encoding/json"
	"os"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"golang.org/x/sys/unix"
)

// This target witness is historical only. A source receipt must pin the
// witness itself before a route can use it, even if bound.json exists.
type damageStartupBinding struct {
	Version      int             `json:"version"`
	ResultSHA256 string          `json:"result_sha256"`
	Workspace    ObjectIdentity  `json:"workspace"`
	Allocation   ObjectIdentity  `json:"allocation"`
	Ownership    ObjectIdentity  `json:"ownership"`
	History      ObjectIdentity  `json:"history"`
	Prepared     damageRecordPin `json:"prepared"`
	Launch       damageRecordPin `json:"launch"`
	Completed    damageRecordPin `json:"completed"`
	Owner        damageRecordPin `json:"owner"`
	Containment  damageRecordPin `json:"containment"`
	Launched     damageRecordPin `json:"launched"`
	Intent       damageRecordPin `json:"intent"`
	Started      damageRecordPin `json:"started"`
}

func writeDamagePin(dir *os.File, name string, value any) (damageRecordPin, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return damageRecordPin{}, err
	}
	var stamp unix.Stat_t
	if err = writeExclusivePinnedAt(dir, name, value, &stamp); err != nil {
		return damageRecordPin{}, err
	}
	return damagePin(stamp, raw), nil
}

func damageHistoryIntent(s PersistentStatus) PersistentStatus {
	s.State = "starting"
	s.GuestBootID = ""
	s.Evidence = Evidence{}
	return s
}

// launch.json is the pre-spawn intent. Project the same startup into
// manager history only after successful completion sync. Never resume
// a partial projection or reuse an existing history directory.
func (l *damageLaunch) bindStartup(r CheckpointDamageRecoveryResult, proof *damageSpawnCheck, original LaunchedOwnership, launched, completed damageRecordPin) error {
	if err := mkdirJournalAt(l.root, persistentJournalName); err != nil {
		return err
	}
	history, err := openPrivateJournalBeneath(l.root, persistentJournalName)
	if err != nil {
		return err
	}
	defer history.Close()
	if err = syncJournalDir(l.root); err != nil {
		return err
	}
	b := damageStartupBinding{Version: 1, ResultSHA256: r.SHA256(), Prepared: l.prepared, Launch: l.marker, Completed: completed, Ownership: proof.ownershipDir, Owner: proof.prepared, Containment: proof.containment, Launched: launched}
	for file, dst := range map[*os.File]*ObjectIdentity{l.root: &b.Workspace, l.journal: &b.Allocation, history: &b.History} {
		if *dst, _, err = ownershipObjectFD(int(file.Fd())); err != nil {
			return err
		}
	}
	id := r.Status.OperationID
	if b.Intent, err = writeDamagePin(history, id+".intent.json", damageHistoryIntent(r.Status)); err != nil {
		return err
	}
	if b.Started, err = writeDamagePin(history, id+".started.json", r.Status); err != nil {
		return err
	}
	if err = l.verifyBinding(b, r, proof, original, 9); err != nil {
		return err
	}
	pin, err := writeDamagePin(l.journal, "bound.json", b)
	if err != nil {
		return err
	}
	verify := func() error {
		if err := l.verifyBinding(b, r, proof, original, 10); err != nil {
			return err
		}
		if _, got, e := readDamageRecord(l.journal, "bound.json"); e != nil || got != pin {
			return ErrRecoveryRequired
		}
		return l.checkStartedDisks()
	}
	if err = l.witness(pin, b.ResultSHA256, verify); err != nil {
		return err
	}
	l.bound = pin
	return nil
}

func (l *damageLaunch) verifyBinding(b damageStartupBinding, r CheckpointDamageRecoveryResult, proof *damageSpawnCheck, original LaunchedOwnership, count int) error {
	if b.Version != 1 || !r.ValidFor(l.claim.Command) || r.SHA256() != b.ResultSHA256 ||
		b.Prepared != l.prepared || b.Launch != l.marker ||
		b.Owner != proof.prepared || b.Containment != proof.containment || b.Ownership != proof.ownershipDir || l.intact(count) != nil {
		return ErrRecoveryRequired
	}
	raw, pin, err := readDamageRecord(l.journal, "launch.json")
	var launch damageLaunchIntent
	if err != nil || pin != b.Launch || decode(raw, &launch) != nil || snapshotHash(launch) != pin.SHA256 ||
		launch.Version != 1 || launch.Prepared != b.Prepared || launch.HostBootID != r.CurrentCompatibility.HostBootID ||
		launch.OperationID != r.Status.OperationID || launch.CommandSHA256 != r.Command.SHA256() || launch.ProfileSHA256 != r.Status.ProfileSHA256 ||
		!checkpointTime(launch.IssuedAt) || !checkpointTime(launch.ExpiresAt) || launch.IssuedAt.Before(r.Command.Candidate.IssuedAt) ||
		launch.ExpiresAt.Sub(launch.IssuedAt) > executiongrant.CheckpointMaxLifetime || r.Status.StartedAt.Before(launch.IssuedAt) ||
		original.LaunchedAt.Before(r.Status.StartedAt) || original.LaunchedAt.After(r.CompletedAt) || !r.CompletedAt.Before(launch.ExpiresAt) {
		return ErrRecoveryRequired
	}
	if _, got, e := readDamageRecord(l.journal, "completed.json"); e != nil || got != b.Completed || got.SHA256 != snapshotHash(r) {
		return ErrRecoveryRequired
	}
	if got, e := proof.launchedRecord(l.root, r.Runtime, original); e != nil || got != b.Launched {
		return ErrRecoveryRequired
	}
	history, err := openPrivateJournalBeneath(l.root, persistentJournalName)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer history.Close()
	for file, want := range map[*os.File]ObjectIdentity{l.root: b.Workspace, l.journal: b.Allocation, history: b.History} {
		if got, _, e := ownershipObjectFD(int(file.Fd())); e != nil || got != want {
			return ErrRecoveryRequired
		}
	}
	if names, e := listJournalAt(history, 3); e != nil || len(names) != 2 {
		return ErrRecoveryRequired
	}
	id := r.Status.OperationID
	if _, got, e := readDamageRecord(history, id+".intent.json"); e != nil || got != b.Intent || got.SHA256 != snapshotHash(damageHistoryIntent(r.Status)) {
		return ErrRecoveryRequired
	}
	if _, got, e := readDamageRecord(history, id+".started.json"); e != nil || got != b.Started || got.SHA256 != snapshotHash(r.Status) {
		return ErrRecoveryRequired
	}
	return sameJournalEntry(l.root, persistentJournalName, history)
}
