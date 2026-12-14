package hostruntime

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

// ObserveTeardownTerminalsAt reads only the terminal journals for the given
// ordered owners under a caller-pinned, drained workspace. The caller retains
// the descriptor and must independently verify inventory coverage, routes,
// full lineage and resource release. This observation grants no authority.
func ObserveTeardownTerminalsAt(ctx context.Context, workspace *os.File, owners []string) ([]TeardownTerminal, error) {
	if ctx == nil || workspace == nil || len(owners) == 0 || len(owners) > 1024 {
		return nil, ErrInvalid
	}
	st, err := journalStat(workspace)
	if err != nil || st.Mode != unix.S_IFDIR|0700 || st.Uid != 0 {
		return nil, ErrRecoveryRequired
	}
	r := deletedSnapshotReader{ctx: ctx, root: workspace, stats: map[string]unix.Stat_t{".": st}}
	out := make([]TeardownTerminal, len(owners))
	for i, owner := range owners {
		if !operationPattern.MatchString(owner) || i > 0 && owners[i-1] >= owner {
			return nil, ErrInvalid
		}
		out[i], err = r.terminal(owner)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			return nil, ErrRecoveryRequired
		}
	}
	if err = r.unchanged(); err != nil {
		return nil, err
	}
	return out, nil
}

// An existing journal must be a complete pair. Never fall back to another
// deletion family after observing a partial, malformed or unreadable one.
func (r *deletedSnapshotReader) terminalFamily(name string) ([]string, error) {
	dir, err := r.open(name, true)
	if errors.Is(err, unix.ENOENT) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	names, err := dir.Readdirnames(3)
	if (err != nil && err != io.EOF) || len(names) != 2 {
		return nil, ErrRecoveryRequired
	}
	slices.Sort(names)
	return names, nil
}

func (r *deletedSnapshotReader) terminal(owner string) (TeardownTerminal, error) {
	base := "fleet/" + owner + "/"
	ordinary, err := r.terminalFamily(base + persistentDeletionFamily)
	if err != nil {
		return TeardownTerminal{}, err
	}
	warm, err := r.terminalFamily(base + checkpointCleanupFamily)
	if err != nil || (ordinary == nil) == (warm == nil) {
		return TeardownTerminal{}, ErrRecoveryRequired
	}
	var stopped PersistentStatus
	if ordinary != nil {
		head := strings.TrimSuffix(ordinary[0], ".intent.json")
		if !operationPattern.MatchString(head) || ordinary[0] != head+".intent.json" || ordinary[1] != head+".receipt.json" {
			return TeardownTerminal{}, ErrRecoveryRequired
		}
		intent, err := r.record(RebootDeletedOwnerRecordPath(owner, head, "intent"))
		if err != nil {
			return TeardownTerminal{}, err
		}
		raw, err := r.record(RebootDeletedOwnerRecordPath(owner, head, "receipt"))
		var deleted DeleteReceipt
		if err != nil || !bytes.Equal(raw, intent) || !nodeHeldDecode(raw, &deleted) {
			return TeardownTerminal{}, ErrRecoveryRequired
		}
		raw, err = r.record(base + persistentJournalName + "/" + head + ".stopped.json")
		if err != nil || !nodeHeldDecode(raw, &stopped) {
			return TeardownTerminal{}, ErrRecoveryRequired
		}
		return ordinaryTerminal(owner, head, stopped, deleted)
	}
	if warm[0] != "completed.json" || warm[1] != "intent.json" {
		return TeardownTerminal{}, ErrRecoveryRequired
	}
	read := func(name string, v any) bool {
		raw, err := r.recordBounded(base+name, checkpointCleanupMetadataLimit)
		return err == nil && nodeHeldDecode(raw, v)
	}
	var command CheckpointCleanupCommand
	var result CheckpointCleanupResult
	if !read(checkpointCleanupFamily+"/intent.json", &command) || !read(checkpointCleanupFamily+"/completed.json", &result) || !result.ValidFor(command) {
		return TeardownTerminal{}, ErrRecoveryRequired
	}
	prefix := checkpointJournalName + "/" + command.StartOperationID
	var resumed ResumeResult
	if !read(prefix+".resumed.json", &resumed) || !read(prefix+teardownStopped, &stopped) {
		return TeardownTerminal{}, ErrRecoveryRequired
	}
	return warmTerminal(owner, resumed, stopped, result)
}
