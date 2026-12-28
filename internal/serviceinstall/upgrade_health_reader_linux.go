//go:build linux

package serviceinstall

import (
	"bytes"
	"context"
	"math"
	"os/exec"
	"time"

	"golang.org/x/sys/unix"
)

func nodeHealthUsec() (uint64, error) {
	var stamp unix.Timespec
	if unix.ClockGettime(unix.CLOCK_MONOTONIC, &stamp) != nil ||
		stamp.Sec < 0 || stamp.Nsec < 0 || stamp.Nsec >= 1_000_000_000 {
		return 0, ErrRecoveryRequired
	}
	fraction := uint64(stamp.Nsec / 1000)
	if uint64(stamp.Sec) > (math.MaxUint64-fraction)/1_000_000 {
		return 0, ErrRecoveryRequired
	}
	usec := uint64(stamp.Sec)*1_000_000 + fraction
	if usec == 0 {
		return 0, ErrRecoveryRequired
	}
	return usec, nil
}

func nodeHealthJournalArgs(cursor string) ([]string, error) {
	args := []string{
		"--boot=0", "--unit=" + nodeUnitName, "--output=json", "-q", "--no-pager",
		"--output-fields=__CURSOR,_BOOT_ID,__MONOTONIC_TIMESTAMP,MESSAGE,_PID,_SYSTEMD_UNIT,UNIT,_SYSTEMD_INVOCATION_ID,INVOCATION_ID,MESSAGE_ID,_LINE_BREAK,JOB_TYPE,JOB_RESULT",
	}
	if cursor == "" {
		return append(args, "-n", "1"), nil
	}
	if !validNodeJournalCursor(cursor) {
		return nil, ErrRecoveryRequired
	}
	// Include the anchor so the parser can reject a seek past a rotated row.
	return append(args, "--cursor="+cursor), nil
}

// Keep the buffer private so io.Copy cannot bypass Write via ReadFrom.
// A zero limit rejects diagnostics without storing their contents.
type nodeJournalOutput struct {
	buf   bytes.Buffer
	limit int
}

func (b *nodeJournalOutput) Write(p []byte) (int, error) {
	if len(p) > b.limit-b.buf.Len() {
		return 0, ErrRecoveryRequired
	}
	return b.buf.Write(p)
}

func (b *nodeJournalOutput) result(ctx context.Context, err error) ([]byte, error) {
	if err != nil || upgradeReviewExpired(ctx) || b.buf.Len() == 0 {
		return nil, ErrRecoveryRequired
	}
	return b.buf.Bytes(), nil
}

func readNodeHealthJournal(ctx context.Context, cursor string) ([]byte, error) {
	args, err := nodeHealthJournalArgs(cursor)
	if err != nil || upgradeReviewExpired(ctx) {
		return nil, ErrRecoveryRequired
	}
	const binary = "/usr/bin/journalctl"
	ctx, cancel := commandContext(ctx, binary, args...)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C", "SYSTEMD_PAGER=cat"}
	cmd.WaitDelay = time.Second
	stdout := nodeJournalOutput{limit: nodeJournalMaxBytes}
	cmd.Stdout = &stdout
	cmd.Stderr = &nodeJournalOutput{}
	// Run waits for both copies and returns their errors even on exit 0.
	return stdout.result(ctx, cmd.Run())
}
