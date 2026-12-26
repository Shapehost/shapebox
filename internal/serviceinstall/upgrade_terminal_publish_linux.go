package serviceinstall

import (
	"context"
	"encoding/json"
	"os"
	"runtime"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// Publish only on the write path that synced the receipt. An interrupted
// apply must preserve the exact names it left for independent recovery.
// The installer exclusively owns the staging directory throughout.
func (r *nodeStartRecord) publishTerminal(ctx context.Context, s *terminalStage, p upgradegrant.Publication, t upgradegrant.Terminal, check func(context.Context) error, syncFile func(*os.File) error) (err error) {
	if r == nil || r.failed || r.receipt == nil || r.completed == nil {
		return ErrRecoveryRequired
	}
	defer func() {
		if err != nil {
			r.failed = true
		}
	}()
	if s == nil || s.data != r.data || !s.intact() || check == nil || syncFile == nil ||
		!t.Valid() || !p.Valid() || t.Pending() != p.Ack.Pending || r.terminal != t || r.publication != p ||
		r.verify(ctx) != nil || check(ctx) != nil || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	// Consume the receipt binding even if subsequent publication fails.
	r.publication = upgradegrant.Publication{}
	held, err := openNodeHealthFiles(r.data, p.Ack)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer held.close()
	old := r.marker
	state := old.state
	ack := held.ack
	st := ack.fileStamp
	if held.marker.fileStamp != old.fileStamp || st.Dev != p.Device || st.Ino != p.Inode || int64(st.Changed.Sec) != p.ChangedSec || int64(st.Changed.Nsec) != p.ChangedNsec || st.Size != p.Size {
		return ErrRecoveryRequired
	}
	raw, err := json.Marshal(t)
	if err != nil {
		return ErrRecoveryRequired
	}
	staged, err := s.create(raw, syncFile)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer func() {
		if staged.Close() != nil {
			err = ErrRecoveryRequired
		}
	}()
	defer runtime.KeepAlive(s)
	valid := func() bool {
		return !upgradeReviewExpired(ctx) && check(ctx) == nil && r.verify(ctx) == nil && upgradeAgentRecordAbsent(state, nodeHealthAckName+".tmp") && upgradeAgentRecordAbsent(state, "revoked.json") && !upgradeReviewExpired(ctx)
	}
	originalAck := func() bool {
		var now unix.Stat_t
		return terminalFileMatches(state, nodeHealthAckName, ack.file, ack.raw) && unix.Fstat(int(ack.file.Fd()), &now) == nil && interruptedStamp(now) == st
	}
	if !valid() || !s.intact("marker") || !originalAck() || !terminalFileMatches(s.dir, "marker", staged, raw) {
		return ErrRecoveryRequired
	}
	src, dst := int(s.dir.Fd()), int(state.Fd())
	if unix.Renameat2(src, "marker", dst, upgradeReportMarkerName, unix.RENAME_EXCHANGE) != nil {
		return ErrRecoveryRequired
	}
	// An exchange preserves a concurrent replacement. Do not remove any
	// displaced object unless both sides match their original descriptors.
	next, err := openUpgradeReportMarker(r.data)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer old.close()
	r.marker = next
	displaced := func() bool { return terminalFileMatches(s.dir, "marker", old.file, old.raw) }
	published := func() bool { return terminalFileMatches(state, upgradeReportMarkerName, staged, raw) }
	syncPair := func() bool { return syncFile(state) == nil && syncFile(s.dir) == nil }
	if !published() || !displaced() || !syncPair() || !valid() || !s.intact("marker") || !displaced() || !originalAck() {
		return ErrRecoveryRequired
	}
	// Never unlink by name in the writable agent directory. Move the
	// original acknowledgement into the protected directory without clobbering.
	if unix.Renameat2(dst, nodeHealthAckName, src, "ack", unix.RENAME_NOREPLACE) != nil {
		return ErrRecoveryRequired
	}
	retired := func() bool {
		return terminalFileMatches(s.dir, "ack", ack.file, ack.raw) && upgradeAgentRecordAbsent(state, nodeHealthAckName)
	}
	if !retired() || !syncPair() || !valid() || !s.intact("marker", "ack") || !published() || !displaced() || !retired() {
		return ErrRecoveryRequired
	}
	if unix.Unlinkat(src, "ack", 0) != nil || !displaced() || unix.Unlinkat(src, "marker", 0) != nil || syncFile(s.dir) != nil || !valid() || !s.intact() || !published() || !upgradeAgentRecordAbsent(state, nodeHealthAckName) {
		return ErrRecoveryRequired
	}
	return nil
}
