package serviceinstall

import (
	"bytes"
	"context"
	"io"
	"os"
	"runtime"
	"time"

	"golang.org/x/sys/unix"
)

const upgradeReportMarkerName = "service-upgrade-pending.json"

// A private first-delivery comparison. The caller retains the pinned DATA
// descriptor and installer lock. review must independently authenticate the
// reporter, installation, issuer and complete journal and return the exact
// verified terminal receipt. No marker grants permission to apply or ack.
func verifyUpgradeReportMarker(ctx context.Context, data *os.File, capability []byte, review func(context.Context, upgradeReport) (string, error)) error {
	if upgradeReviewExpired(ctx) || data == nil || review == nil || len(capability) > 16<<10 {
		return ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	raw := bytes.Clone(capability)
	report, err := parseUpgradeReport(raw)
	if err != nil || report.Outcome != "completed" {
		return ErrRecoveryRequired
	}
	// Keep the first descriptors open through the second walk. A removed
	// inode cannot be recycled into a matching replacement during review.
	root, err := lockedUpgradeDataStamp(data)
	if err != nil {
		return ErrRecoveryRequired
	}
	first, err := openUpgradeReportMarker(data)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer first.close()
	marker, err := parseUpgradeReport(first.raw)
	if err != nil || marker != report || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	receipt, err := review(ctx, report)
	if err != nil || upgradeReviewExpired(ctx) || !report.matchesReceipt(receipt) {
		return ErrRecoveryRequired
	}
	after, err := openUpgradeReportMarker(data)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer after.close()
	final, err := lockedUpgradeDataStamp(data)
	if err != nil || final != root || first.stateStamp != after.stateStamp || first.fileStamp != after.fileStamp ||
		!bytes.Equal(first.raw, after.raw) || !bytes.Equal(raw, capability) || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}

func (report upgradeReport) matchesReceipt(receipt string) bool {
	var terminal upgradeJournalReceipt
	return len(receipt) > 0 && len(receipt) <= 16<<10 && hash([]byte(receipt)) == report.Receipt &&
		canonicalUpgradeRecord(receipt, &terminal) && terminal.Outcome == report.Outcome &&
		terminal.Binding.AuthorizationSHA256 == report.Authorization && terminal.Binding.PlanSHA256 == report.Plan
}

type upgradeReportMarker struct {
	state, file           *os.File
	stateStamp, fileStamp upgradeJournalStamp
	raw                   []byte
}

func (m *upgradeReportMarker) close() {
	if m.file != nil {
		if m.file.Name() == upgradeIdentityName {
			clear(m.raw)
		}
		m.file.Close()
	}
	m.state.Close()
}

func openUpgradeReportMarker(data *os.File) (*upgradeReportMarker, error) {
	return openUpgradeAgentRecord(data, upgradeReportMarkerName)
}

func openUpgradeAgentRecord(data *os.File, name string) (*upgradeReportMarker, error) {
	mode := uint32(0400)
	switch name {
	case upgradeReportMarkerName, nodeHealthAckName:
	case upgradeIdentityName:
		mode = 0600
	default:
		return nil, ErrRecoveryRequired
	}
	defer runtime.KeepAlive(data)
	var root unix.Stat_t
	if unix.Fstat(int(data.Fd()), &root) != nil || root.Mode != unix.S_IFDIR|0700 || root.Uid != 0 || root.Gid != 0 {
		return nil, ErrRecoveryRequired
	}
	s := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp)}
	state, err := s.open(data, "service-agent", true)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	m := &upgradeReportMarker{state: state, stateStamp: s.stamps[state.Name()]}
	fail := func() (*upgradeReportMarker, error) {
		m.close()
		return nil, ErrRecoveryRequired
	}
	// Refuse special files before opening and compare the pinned descriptor
	// with the named object before and after the bounded read.
	stamp := func(st unix.Stat_t) upgradeJournalStamp {
		return upgradeJournalStamp{uint64(st.Dev), st.Ino, st.Ctim, st.Size}
	}
	valid := func(st unix.Stat_t) bool {
		return st.Mode == unix.S_IFREG|mode && st.Uid == UID && st.Gid == GID && st.Nlink == 1 && st.Size > 0 && st.Size <= 16<<10
	}
	parent := int(state.Fd())
	var listed, opened unix.Stat_t
	if unix.Fstatat(parent, name, &listed, unix.AT_SYMLINK_NOFOLLOW) != nil || !valid(listed) {
		return fail()
	}
	fd, err := unix.Openat2(parent, name, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_NOCTTY | unix.O_CLOEXEC | unix.O_NOATIME,
		Resolve: drainResolve | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return fail()
	}
	m.file = os.NewFile(uintptr(fd), name)
	m.fileStamp = stamp(listed)
	if unix.Fstat(fd, &opened) != nil || !valid(opened) || stamp(opened) != m.fileStamp {
		return fail()
	}
	// Allocate once so private identity bytes can be cleared on every exit.
	m.raw = make([]byte, listed.Size)
	_, err = io.ReadFull(m.file, m.raw)
	if err != nil ||
		unix.Fstat(fd, &opened) != nil || !valid(opened) || stamp(opened) != m.fileStamp ||
		unix.Fstatat(parent, name, &listed, unix.AT_SYMLINK_NOFOLLOW) != nil || !valid(listed) || stamp(listed) != m.fileStamp ||
		unix.Fstatat(int(data.Fd()), "service-agent", &listed, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		listed.Mode != unix.S_IFDIR|0700 || listed.Uid != UID || listed.Gid != GID || stamp(listed) != m.stateStamp {
		return fail()
	}
	return m, nil
}
