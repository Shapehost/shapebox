package serviceinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"reflect"
	"runtime"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

const (
	nodeStartedName  = "node_started.json"
	nodeVerifiedName = "node_verified.json"
)

// The caller retains the original DATA descriptor and exclusive authority.
// Keep both the pending marker and the attempt directory open through the
// running review. The agent can change its other files after startup.
type nodeStartRecord struct {
	terminal                  upgradegrant.Terminal
	publication               upgradegrant.Publication
	data, dir, file, verified *os.File
	completed, receipt        *os.File
	root                      upgradeJournalStamp
	marker                    *upgradeReportMarker
	journal                   *upgradeJournalSnapshot
	attempt                   string
	raw, verifiedRaw          []byte
	failed                    bool
}

func pinNodeStart(ctx context.Context, data *os.File, authenticated *upgradeJournalSnapshot, proof upgradeHistoricalProof, plan upgradeJournalPlan) (*nodeStartRecord, error) {
	if upgradeReviewExpired(ctx) || data == nil || authenticated == nil {
		return nil, ErrRecoveryRequired
	}
	root, err := lockedUpgradeDataStamp(data)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	name, raw, err := nodeStartedRecord(data, authenticated, proof, plan)
	if err != nil || len(name) < 6 || len(raw) == 0 || int64(len(raw)) > authenticated.remaining || upgradeReviewExpired(ctx) {
		return nil, ErrRecoveryRequired
	}
	// Reserve the rest of the journal before dispatch, including the
	// largest eligible receipt. Each stage links to the canonical prior bytes.
	var started upgradeJournalStage
	if !canonicalUpgradeRecord(string(raw), &started) || started.Stage != "node_started" {
		return nil, ErrRecoveryRequired
	}
	verifiedRaw, err := json.Marshal(upgradeJournalStage{"node_verified", started.Binding, hash(raw)})
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	completedRaw, err := json.Marshal(upgradeJournalStage{"completed", started.Binding, hash(verifiedRaw)})
	if err != nil || int64(len(raw)+len(verifiedRaw)+len(completedRaw)+(16<<10)) > authenticated.remaining {
		return nil, ErrRecoveryRequired
	}
	marker, err := openUpgradeReportMarker(data)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	r := &nodeStartRecord{data: data, root: root, marker: marker, attempt: name, raw: raw, verifiedRaw: verifiedRaw}
	fail := func() (*nodeStartRecord, error) { r.close(); return nil, ErrRecoveryRequired }
	pending, ok := upgradegrant.ParsePending(marker.raw)
	if !ok || pending.Plan != name[5:] || pending.Authorization != plan.Binding.AuthorizationSHA256 || !cleanUpgradeStart(marker.state) {
		return fail()
	}
	// Own the comparison snapshot so a caller cannot change our expectations.
	r.journal, err = scanUpgradeRecords(data)
	if err != nil || !reflect.DeepEqual(r.journal, authenticated) {
		return fail()
	}
	pins := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp)}
	parent, err := pins.open(data, "service-upgrade", true)
	if err != nil {
		return fail()
	}
	r.dir, err = pins.open(parent, name, true)
	if parent.Close() != nil || err != nil {
		return fail()
	}
	for path, stamp := range pins.stamps {
		if r.journal.stamps[path] != stamp {
			return fail()
		}
	}
	if r.verify(ctx) != nil {
		return fail()
	}
	return r, nil
}

func (r *nodeStartRecord) verify(ctx context.Context) error {
	if r == nil || r.failed || r.dir == nil {
		return ErrRecoveryRequired
	}
	r.failed = true
	if upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	root, err := lockedUpgradeDataStamp(r.data)
	if err != nil || root != r.root {
		return ErrRecoveryRequired
	}
	current, err := scanUpgradeRecords(r.data)
	if err != nil || !reflect.DeepEqual(r.journal, current) {
		return ErrRecoveryRequired
	}
	marker, err := openUpgradeReportMarker(r.data)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer marker.close()
	if marker.stateStamp.Dev != r.marker.stateStamp.Dev || marker.stateStamp.Ino != r.marker.stateStamp.Ino || marker.fileStamp != r.marker.fileStamp || !bytes.Equal(marker.raw, r.marker.raw) {
		return ErrRecoveryRequired
	}
	defer runtime.KeepAlive(r)
	var st unix.Stat_t
	for _, f := range []*os.File{r.dir, r.file, r.verified, r.completed, r.receipt} {
		if f != nil && (unix.Fstat(int(f.Fd()), &st) != nil || interruptedStamp(st) != current.stamps[f.Name()]) {
			return ErrRecoveryRequired
		}
	}
	end, err := lockedUpgradeDataStamp(r.data)
	if err != nil || end != root || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	r.failed = false
	return nil
}

// Append once, after successful synchronous startup. Never repair, unlink
// or retry even a partial write. A failed sync leaves recovery evidence.
func (r *nodeStartRecord) record(ctx context.Context, syncFile func(*os.File) error) error {
	if r == nil {
		return ErrRecoveryRequired
	}
	return r.appendRecord(ctx, nodeStartedName, r.raw, &r.file, syncFile)
}

// Only the caller that corroborated the first heartbeat and reviewed the
// running services may advance the same held attempt to node_verified.
func (r *nodeStartRecord) recordVerified(ctx context.Context, syncFile func(*os.File) error) error {
	if r == nil {
		return ErrRecoveryRequired
	}
	return r.appendRecord(ctx, nodeVerifiedName, r.verifiedRaw, &r.verified, syncFile)
}

// The caller prepares the canonical bytes. Keep the four destinations
// closed and ordered. Reject a duplicate without poisoning an intact pin.
// Once an append begins, any uncertainty requires recovery.
func (r *nodeStartRecord) appendRecord(ctx context.Context, name string, raw []byte, slot **os.File, syncFile func(*os.File) error) error {
	if r == nil || slot == nil || *slot != nil {
		return ErrRecoveryRequired
	}
	switch {
	case slot == &r.file && name == nodeStartedName:
	case slot == &r.verified && name == nodeVerifiedName && r.file != nil:
	case slot == &r.completed && name == "completed.json" && r.verified != nil:
	case slot == &r.receipt && name == "receipt.json" && r.completed != nil:
	default:
		return ErrRecoveryRequired
	}
	if r.verify(ctx) != nil {
		return ErrRecoveryRequired
	}
	r.failed = true
	if syncFile == nil || len(raw) == 0 || len(raw) > 16<<10 || int64(len(raw)) > r.journal.remaining {
		return ErrRecoveryRequired
	}
	if r.file != nil && r.journal.records[r.attempt][nodeStartedName] != string(r.raw) ||
		r.verified != nil && r.journal.records[r.attempt][nodeVerifiedName] != string(r.verifiedRaw) {
		return ErrRecoveryRequired
	}
	if appendStartFile(r.dir, r.journal, r.attempt, name, raw, slot, syncFile) != nil {
		return ErrRecoveryRequired
	}
	r.failed = false
	return r.verify(ctx)
}

func (r *nodeStartRecord) close() error {
	if r == nil {
		return ErrRecoveryRequired
	}
	r.failed = true
	var err error
	for _, f := range []*os.File{r.receipt, r.completed, r.verified, r.file, r.dir, r.marker.file, r.marker.state} {
		if f != nil && f.Close() != nil {
			err = ErrRecoveryRequired
		}
	}
	return err
}

// Only the active writer may advance its private snapshot. The caller
// checks the complete journal again before using it and closes the slot.
func appendStartFile(attemptDir *os.File, snapshot *upgradeJournalSnapshot, attempt, name string, raw []byte, slot **os.File, syncFile func(*os.File) error) error {
	switch name {
	case "plan.json", "intent.json", "staged.json", "admission_closed.json", "helper_quiescent.json", "helper_stopped.json", "swap_intent.json", "swapped.json", "helper_started.json", "helper_verified.json", "rollback_intent.json", "admission_reopen_intent.json", nodeStartedName, nodeVerifiedName, "completed.json", "receipt.json":
	default:
		return ErrRecoveryRequired
	}
	raw = bytes.Clone(raw)
	fd, err := unix.Openat2(int(attemptDir.Fd()), name, &unix.OpenHow{
		Flags: unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_NOCTTY,
		Mode:  0600, Resolve: drainResolve | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return ErrRecoveryRequired
	}
	held := os.NewFile(uintptr(fd), attemptDir.Name()+"/"+name)
	*slot = held
	n, err := held.Write(raw)
	var file, dir unix.Stat_t
	if err != nil || n != len(raw) || unix.Fstat(fd, &file) != nil || unix.Fstat(int(attemptDir.Fd()), &dir) != nil ||
		file.Mode != unix.S_IFREG|0600 || file.Uid != 0 || file.Gid != 0 || file.Nlink != 1 || file.Size != int64(n) {
		return ErrRecoveryRequired
	}
	before := snapshot.stamps[attemptDir.Name()]
	if before.Dev != uint64(dir.Dev) || before.Ino != dir.Ino || syncFile(held) != nil || syncFile(attemptDir) != nil {
		return ErrRecoveryRequired
	}
	// Only the new record and its immediate parent's metadata may change.
	snapshot.stamps[attemptDir.Name()] = interruptedStamp(dir)
	snapshot.stamps[held.Name()] = interruptedStamp(file)
	snapshot.records[attempt][name] = string(raw)
	snapshot.remaining -= int64(n)
	return nil
}
