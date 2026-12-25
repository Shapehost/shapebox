package serviceinstall

import (
	"bytes"
	"context"
	"os"
	"reflect"
	"runtime"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

const nodeStartedName = "node_started.json"

// The caller retains the original DATA descriptor and exclusive authority.
// Keep both the pending marker and the attempt directory open through the
// running review. The agent can change its other files after startup.
type nodeStartRecord struct {
	data, dir, file *os.File
	root            upgradeJournalStamp
	marker          *upgradeReportMarker
	journal         *upgradeJournalSnapshot
	attempt         string
	raw             []byte
	failed          bool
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
	marker, err := openUpgradeReportMarker(data)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	r := &nodeStartRecord{data: data, root: root, marker: marker, attempt: name, raw: raw}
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
	for _, f := range []*os.File{r.dir, r.file} {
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
	if r == nil || r.file != nil || r.verify(ctx) != nil {
		return ErrRecoveryRequired
	}
	r.failed = true
	if syncFile == nil {
		return ErrRecoveryRequired
	}
	fd, err := unix.Openat2(int(r.dir.Fd()), nodeStartedName, &unix.OpenHow{
		Flags: unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_NOCTTY,
		Mode:  0600, Resolve: drainResolve | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return ErrRecoveryRequired
	}
	r.file = os.NewFile(uintptr(fd), r.dir.Name()+"/"+nodeStartedName)
	n, err := r.file.Write(r.raw)
	var file, dir unix.Stat_t
	if err != nil || n != len(r.raw) || unix.Fstat(fd, &file) != nil || unix.Fstat(int(r.dir.Fd()), &dir) != nil ||
		file.Mode != unix.S_IFREG|0600 || file.Uid != 0 || file.Gid != 0 || file.Nlink != 1 || file.Size != int64(n) {
		return ErrRecoveryRequired
	}
	before := r.journal.stamps[r.dir.Name()]
	if before.Dev != uint64(dir.Dev) || before.Ino != dir.Ino || syncFile(r.file) != nil || syncFile(r.dir) != nil {
		return ErrRecoveryRequired
	}
	// Only the new record and its immediate parent's metadata may change.
	r.journal.stamps[r.dir.Name()] = interruptedStamp(dir)
	r.journal.stamps[r.file.Name()] = interruptedStamp(file)
	r.journal.records[r.attempt][nodeStartedName] = string(r.raw)
	r.journal.remaining -= int64(n)
	r.failed = false
	return r.verify(ctx)
}

func (r *nodeStartRecord) close() error {
	if r == nil {
		return ErrRecoveryRequired
	}
	r.failed = true
	var err error
	for _, f := range []*os.File{r.file, r.dir, r.marker.file, r.marker.state} {
		if f != nil && f.Close() != nil {
			err = ErrRecoveryRequired
		}
	}
	return err
}
