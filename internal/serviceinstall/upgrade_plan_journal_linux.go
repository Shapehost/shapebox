package serviceinstall

import (
	"context"
	"fmt"
	"io"
	"maps"
	"os"
	"reflect"
	"runtime"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

// The caller must retain the DATA pin and installation lock throughout.
// Checking the next proposal grants no permission to mutate the journal.
func (s upgradeCurrentSource) checkNext(ctx context.Context, data *os.File, next upgradeProposal) error {
	if upgradeReviewExpired(ctx) || !next.journalOnly() {
		return ErrRecoveryRequired
	}
	timer := upgradeReviewClock{clock: next.Clock}
	next.Clock = timer.sample
	if _, err := s.verifyJournal(ctx, data, &next); err != nil {
		return err
	}
	// Both immutable records have passed size, canonical and authority
	// checks. Recover their deadlines without invoking the proposal again.
	var plan upgradeJournalPlan
	var evidence upgradePlanEvidence
	if decode([]byte(next.Plan), &plan) != nil || decode([]byte(next.Observation), &evidence) != nil {
		return ErrRecoveryRequired
	}
	return timer.check(ctx, plan.Authorization.Payload.ExpiresAt, evidence.CertificateExpires)
}

func (s upgradeCurrentSource) readJournal(ctx context.Context, data *os.File) (upgradeConsumption, error) {
	return s.verifyJournal(ctx, data, nil)
}

// The scanner's two walks bracket record authentication only. Also check
// the locked DATA name and the entire journal across both witness reads
// and the proposal clock. Never reacquire a lock the caller has lost.
func (s upgradeCurrentSource) verifyJournal(ctx context.Context, data *os.File, next *upgradeProposal) (upgradeConsumption, error) {
	if data == nil || upgradeReviewExpired(ctx) {
		return nil, ErrRecoveryRequired
	}
	root, err := lockedUpgradeDataStamp(data)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	before, err := scanUpgradeJournal(data, nil)
	if err != nil || upgradeReviewExpired(ctx) {
		return nil, ErrRecoveryRequired
	}
	// Include both witness reads even if the supplied wall clock stalls.
	// Recheck the DATA lock after the callback and before witness contact.
	start := func() bool {
		if next == nil {
			return true
		}
		if next.Clock == nil || !next.validAt(s, next.Clock()) || upgradeReviewExpired(ctx) {
			return false
		}
		stamp, err := lockedUpgradeDataStamp(data)
		return err == nil && stamp == root
	}
	used, err := s.verifyHistoryAfterPin(ctx, upgradeJournalScanner(data), next, start)
	if err != nil {
		return nil, err
	}
	after, err := scanUpgradeJournal(data, nil)
	final, statErr := lockedUpgradeDataStamp(data)
	if err != nil || statErr != nil || root != final || !reflect.DeepEqual(before, after) || upgradeReviewExpired(ctx) {
		return nil, ErrRecoveryRequired
	}
	return used, nil
}

func upgradeJournalScanner(data *os.File) upgradeScanner {
	return func(snapshot upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
		pins := upgradeJournalPins{snapshot.InstallIntentSHA256, snapshot.InstallReceiptSHA256, snapshot.HeadSHA256}
		return readUpgradeJournal(data, pins, verify)
	}
}

// These pins come from independent verification of the installation. Never
// obtain HeadSHA256 from the directory being scanned.
type upgradeJournalPins struct {
	InstallIntentSHA256, InstallReceiptSHA256, HeadSHA256 string
}

// readUpgradeJournal requires an independently pinned DATA descriptor held
// under the installer lock for the entire operation. Two scans detect changes
// across verification but do not provide isolation from concurrent writers.
func readUpgradeJournal(data *os.File, pins upgradeJournalPins, verify verifyUpgradeRecords) (upgradeConsumption, error) {
	return reviewUpgradeJournal(data, pins, verify, nil)
}

// Only the first-delivery report path supplies a terminal marker. Never
// treat that comparison as a planning scan or acknowledge it from here.
func reviewUpgradeJournal(data *os.File, pins upgradeJournalPins, verify verifyUpgradeRecords, delivery *upgradeDeliveryReview) (upgradeConsumption, error) {
	used, _, err := replayUpgradeJournal(data, pins, verify, delivery, nil)
	return used, err
}

// The active writer needs the settled attempts from this exact replay.
// Its verifier advances issuer and release history and cannot be called a
// second time. Bind the scan to the inventory pinned before the challenges.
func replayUpgradeJournal(data *os.File, pins upgradeJournalPins, verify verifyUpgradeRecords, delivery *upgradeDeliveryReview, expected *upgradeJournalSnapshot) (upgradeConsumption, upgradeReplayHistory, error) {
	if data == nil || verify == nil || !validHash(pins.HeadSHA256) {
		return nil, upgradeReplayHistory{}, ErrRecoveryRequired
	}
	var terminal *upgradeReport
	if delivery != nil {
		terminal = &delivery.report
		if delivery.snapshot != nil || terminal.Receipt != pins.HeadSHA256 {
			return nil, upgradeReplayHistory{}, ErrRecoveryRequired
		}
	}
	before, err := scanUpgradeJournal(data, terminal)
	if err != nil || expected != nil && !reflect.DeepEqual(before, expected) ||
		hash([]byte(before.install["intent.json"])) != pins.InstallIntentSHA256 ||
		hash([]byte(before.install["complete.json"])) != pins.InstallReceiptSHA256 {
		return nil, upgradeReplayHistory{}, ErrRecoveryRequired
	}
	h, err := before.settledHistory(pins.InstallReceiptSHA256, before.attempts, verify)
	if err != nil {
		return nil, upgradeReplayHistory{}, ErrRecoveryRequired
	}
	used, err := consumedUpgradeAuthorizations(h, pins.HeadSHA256)
	if err != nil {
		return nil, upgradeReplayHistory{}, ErrRecoveryRequired
	}
	after, err := scanUpgradeJournal(data, terminal)
	if err != nil || !reflect.DeepEqual(before, after) {
		return nil, upgradeReplayHistory{}, ErrRecoveryRequired
	}
	if delivery != nil {
		delivery.snapshot = before
	}
	return used, h, nil
}

// Every directory supplied here must be settled. Ordinary replay always
// supplies the entire journal, including any unfinished last attempt.
func (s *upgradeJournalSnapshot) settledHistory(install string, attempts []string, verify verifyUpgradeRecords) (upgradeReplayHistory, error) {
	h := upgradeReplayHistory{
		InstallReceiptSHA256: install,
		PendingResolved:      true,
		Attempts:             make([]upgradeReplayAttempt, 0, len(attempts)),
	}
	for i, dir := range attempts {
		records := s.records[dir]
		receipt, ok := records["receipt.json"]
		if !ok {
			return upgradeReplayHistory{}, ErrRecoveryRequired
		}
		_, reopened := records["admission_reopen_intent.json"]
		// The verifier may retain or mutate its input. Keep the snapshot private.
		a, err := verify(maps.Clone(records))
		if err != nil || len(records) != len(a.Stages)+2 || records["plan.json"] == "" {
			return upgradeReplayHistory{}, ErrRecoveryRequired
		}
		for _, stage := range a.Stages {
			if records[stage+".json"] == "" {
				return upgradeReplayHistory{}, ErrRecoveryRequired
			}
		}
		a.Sequence = i + 1
		a.DirectoryPlanSHA256 = dir[5:]
		a.ReceiptSHA256 = hash([]byte(receipt))
		a.ReopenAbsent = !reopened
		a.Stages = slices.Clone(a.Stages)
		h.Attempts = append(h.Attempts, a)
	}
	return h, nil
}

// Conservative offline bounds. Exhaustion is an incomplete scan.
const upgradeJournalLimit = 16 << 20

type upgradeJournalStamp struct {
	Dev, Ino uint64
	Changed  unix.Timespec
	Size     int64
}

type upgradeJournalSnapshot struct {
	attempts  []string
	records   map[string]map[string]string
	install   map[string]string
	stamps    map[string]upgradeJournalStamp
	remaining int64
}

// The live agent atomically persists its identity on heartbeat. Only its
// directory's ctime and size may differ across requests. The caller pins
// the same directory throughout. All journal records, stamps and any
// report marker must remain exact. Planning still requires full equality.
func sameJournalAcrossHeartbeat(before, after *upgradeJournalSnapshot, state string) bool {
	if before == nil || after == nil || !strings.HasSuffix(state, "/service-agent") {
		return false
	}
	a, ok := before.stamps[state]
	b, other := after.stamps[state]
	if !ok || !other || a.Dev == 0 || a.Ino == 0 || a.Dev != b.Dev || a.Ino != b.Ino {
		return false
	}
	copy := *after
	copy.stamps = maps.Clone(after.stamps)
	copy.stamps[state] = a
	return reflect.DeepEqual(before, &copy)
}

func scanUpgradeRecords(data *os.File) (*upgradeJournalSnapshot, error) {
	s := &upgradeJournalSnapshot{
		records:   make(map[string]map[string]string),
		install:   make(map[string]string),
		stamps:    make(map[string]upgradeJournalStamp),
		remaining: upgradeJournalLimit,
	}
	install, err := s.open(data, "service-install", true)
	if err != nil {
		return nil, err
	}
	defer install.Close()
	names, err := journalNames(install, 2)
	if err != nil || !slices.Equal(names, []string{"complete.json", "intent.json"}) {
		return nil, ErrRecoveryRequired
	}
	for _, name := range names {
		s.install[name], err = s.read(install, name)
		if err != nil {
			return nil, err
		}
	}
	journal, err := s.open(data, "service-upgrade", true)
	if err != nil && err != unix.ENOENT {
		return nil, err
	}
	if err == nil {
		defer journal.Close()
		s.attempts, err = journalNames(journal, 1024)
		if err != nil {
			return nil, err
		}
		for i, name := range s.attempts {
			if !strings.HasPrefix(name, fmt.Sprintf("%04d-", i+1)) || !validHash(name[5:]) {
				return nil, ErrRecoveryRequired
			}
			if err := s.readAttempt(journal, name); err != nil {
				return nil, err
			}
		}
	}
	return s, nil
}

func scanUpgradeJournal(data *os.File, terminal *upgradeReport) (*upgradeJournalSnapshot, error) {
	s, err := scanUpgradeRecords(data)
	if err != nil {
		return nil, err
	}
	// Only the active writer may see displaced records. Refuse normal
	// review of a journal while publication or cleanup is uncertain.
	stage, stageErr := s.open(data, terminalStageName, true)
	if stageErr == nil {
		_, inventoryErr := journalNames(stage, 0)
		if stage.Close() != nil || inventoryErr != nil {
			return nil, ErrRecoveryRequired
		}
	} else if stageErr != unix.ENOENT {
		return nil, ErrRecoveryRequired
	}
	if terminal != nil {
		if terminal.Outcome != "completed" || len(s.attempts) == 0 {
			return nil, ErrRecoveryRequired
		}
		last := s.records[s.attempts[len(s.attempts)-1]]
		if hash([]byte(last["receipt.json"])) != terminal.Receipt || hash([]byte(last["plan.json"])) != terminal.Plan {
			return nil, ErrRecoveryRequired
		}
		m, err := openUpgradeReportMarker(data)
		if err != nil {
			return nil, ErrRecoveryRequired
		}
		defer m.close()
		r, err := parseUpgradeReport(m.raw)
		if err != nil || r != *terminal || !upgradeAgentRecordAbsent(m.state, nodeHealthAckName+".tmp") {
			return nil, ErrRecoveryRequired
		}
		s.stamps[m.state.Name()] = m.stateStamp
		s.stamps[upgradeReportMarkerName] = m.fileStamp
		return s, nil
	}
	state, err := s.open(data, "service-agent", true)
	if err != nil {
		return nil, err
	}
	defer state.Close()
	if !upgradeAgentRecordAbsent(state, upgradeReportMarkerName) ||
		!upgradeAgentRecordAbsent(state, nodeHealthAckName) || !upgradeAgentRecordAbsent(state, nodeHealthAckName+".tmp") {
		return nil, ErrRecoveryRequired
	}
	return s, nil
}

func journalNames(dir *os.File, max int) ([]string, error) {
	names, err := dir.Readdirnames(max + 1)
	if err != nil && err != io.EOF || len(names) > max {
		return nil, ErrRecoveryRequired
	}
	slices.Sort(names)
	return names, nil
}

func (s *upgradeJournalSnapshot) readAttempt(journal *os.File, name string) error {
	dir, err := s.open(journal, name, true)
	if err != nil {
		return err
	}
	defer dir.Close()
	names, err := journalNames(dir, 15)
	if err != nil {
		return err
	}
	records := make(map[string]string, len(names))
	for _, base := range names {
		b, err := s.read(dir, base)
		if err != nil {
			return err
		}
		records[base] = b
	}
	s.records[name] = records
	return nil
}

func (s *upgradeJournalSnapshot) read(parent *os.File, name string) (string, error) {
	f, err := s.open(parent, name, false)
	if err != nil {
		return "", err
	}
	defer f.Close()
	size := s.stamps[f.Name()].Size
	b, err := io.ReadAll(io.LimitReader(f, size+1))
	if err != nil || int64(len(b)) != size {
		return "", ErrRecoveryRequired
	}
	s.remaining -= int64(len(b))
	return string(b), nil
}

func (s *upgradeJournalSnapshot) open(parent *os.File, name string, dir bool) (*os.File, error) {
	flags := unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC | unix.O_NOCTTY | unix.O_NOFOLLOW
	mode := uint32(unix.S_IFREG | 0600)
	var uid, gid uint32
	var listed unix.Stat_t
	if dir {
		flags |= unix.O_DIRECTORY
		mode = unix.S_IFDIR | 0700
		if name == "service-agent" {
			uid, gid = UID, GID
		}
	} else {
		// Reject special files before opening them and check the opened identity again.
		if unix.Fstatat(int(parent.Fd()), name, &listed, unix.AT_SYMLINK_NOFOLLOW) != nil || uint32(listed.Mode) != mode {
			return nil, ErrRecoveryRequired
		}
	}
	fd, err := unix.Openat2(int(parent.Fd()), name, &unix.OpenHow{Flags: uint64(flags), Resolve: drainResolve | unix.RESOLVE_NO_XDEV})
	runtime.KeepAlive(parent)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || uint32(st.Mode) != mode || st.Uid != uid || st.Gid != gid ||
		(!dir && (st.Dev != listed.Dev || st.Ino != listed.Ino || st.Nlink != 1 || st.Size <= 0 || st.Size > s.remaining)) {
		unix.Close(fd)
		return nil, ErrRecoveryRequired
	}
	path := parent.Name() + "/" + name
	s.stamps[path] = upgradeJournalStamp{uint64(st.Dev), st.Ino, st.Ctim, st.Size}
	return os.NewFile(uintptr(fd), path), nil
}
