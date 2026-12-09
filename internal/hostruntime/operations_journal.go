package hostruntime

// SEC-90 slice 5a: the smoke operations journal held by descriptor.
//
// Run, Fence, Lookup, the qualification lane's journal check, the legacy
// qualification lookup and the qualification history prune checked the
// <workspace>/operations journal by path (lstat), listed it and read each
// record by its full path, and created the journal, its intents, receipts
// and fences and fsynced it by path. After an exchange of the workspace or
// the journal with a symlink between the check and the open
// (renameat2 RENAME_EXCHANGE), a reader would trust, and a writer would
// publish into, a directory other than the one it checked. Each operation
// now pins the workspace once (the descriptor whose exclusion lock it holds,
// or one opened without following a final symlink), checks it on that
// descriptor with trusted's rule for one component (root-owned, not group-
// or other-writable), creates the journal below it (mkdirat), opens the
// journal with openat2 (no symlink or magic link in any component, never
// above the workspace), checks it on its descriptor as scanJournal checked
// it by path (a directory of the helper's user, mode 0700), and lists,
// reads, creates, removes and fsyncs relative to that descriptor. There is
// no path fallback: without openat2 the journal refuses.
//
// Crash consistency is unchanged: the same records are created with O_EXCL,
// read, fsynced and removed, and the same directories fsynced, in the same
// order and with the same durability labels.

import (
	"context"
	"os"
	"sort"
	"strings"
)

// operationsJournalName is the smoke operations journal below a workspace.
const operationsJournalName = "operations"

// operationsJournalEntries bounds the journal (scanJournalAt refuses more).
const operationsJournalEntries = 2048

// operationsJournalOpenedHook is test-only: when set, it is called with the
// pinned workspace and with every journal descriptor the operations journal
// opens (and with the network workspace and pool the qualification history
// prune opens), before their checks, so a test can move the opened directory away
// inside a product call. It is nil in production and never configured from
// the environment.
var operationsJournalOpenedHook func(*os.File)

// operationsWorkspaceLockedHook is test-only: when set, fence, lookup and
// the qualification history prune call it after they locked the workspace
// and before they pin the descriptor they locked (pinOperationsWorkspace),
// so a test can move the locked workspace away inside the call. It is nil in
// production and never configured from the environment.
var operationsWorkspaceLockedHook func()

// pinOperationsWorkspace returns a descriptor of the workspace the caller
// pinned and locked (fd), checked on that descriptor.
func pinOperationsWorkspace(fd int, workspace string) (*os.File, error) {
	dup, e := dupJournalRoot(fd)
	if e != nil {
		return nil, e
	}
	return checkOperationsWorkspace(os.NewFile(uintptr(dup), workspace))
}

// openOperationsWorkspace pins workspace without following a final symlink
// and checks it on its descriptor. A missing workspace is returned as is
// (os.IsNotExist).
func openOperationsWorkspace(workspace string) (*os.File, error) {
	root, e := openJournalRoot(workspace)
	if e != nil {
		return nil, e
	}
	return checkOperationsWorkspace(root)
}

// checkOperationsWorkspace repeats trusted's rule for the workspace on the
// pinned descriptor: a root-owned directory that is not group- or
// other-writable (validateProfile and validateInspectionProfile check every
// component of the workspace path so before any operation). It closes root
// when it refuses.
func checkOperationsWorkspace(root *os.File) (*os.File, error) {
	if operationsJournalOpenedHook != nil {
		operationsJournalOpenedHook(root)
	}
	st, e := journalStat(root)
	if e == nil && !journalTrustedDirectory(st) {
		e = errUntrustedNamespace
	}
	if e != nil {
		root.Close()
		return nil, e
	}
	return root, nil
}

// openOperationsJournal opens the journal below the pinned workspace,
// checked on its descriptor as a private journal (openPrivateJournalBeneath).
// A missing journal is returned as is (os.IsNotExist).
func openOperationsJournal(root *os.File) (*os.File, error) {
	d, e := openJournalBeneath(root, operationsJournalName)
	if journalLinkRefused(e) {
		return nil, ErrRecoveryRequired
	}
	if e != nil {
		return nil, e
	}
	if operationsJournalOpenedHook != nil {
		operationsJournalOpenedHook(d)
	}
	st, e := journalStat(d)
	if e == nil && !journalPrivateDirectory(st) {
		e = ErrRecoveryRequired
	}
	if e != nil {
		d.Close()
		return nil, e
	}
	return d, nil
}

// openOperationsJournalIn is openOperationsJournal below the workspace at
// path, for the readers that hold no workspace descriptor. A missing
// workspace or journal is returned as is (os.IsNotExist); any other refusal
// of the workspace is the workspace check's error, or ErrRecoveryRequired
// for a workspace that is not a directory.
func openOperationsJournalIn(workspace string) (*os.File, error) {
	root, e := openOperationsWorkspace(workspace)
	if journalLinkRefused(e) {
		return nil, ErrRecoveryRequired
	}
	if e != nil {
		return nil, e
	}
	defer root.Close()
	return openOperationsJournal(root)
}

// scanJournalAt reads the journal below its descriptor dir (opened by
// openOperationsJournal, which made scanJournal's directory checks on it).
// A durable scan fsyncs each record as it reads it and then the directory
// once, after every name it vouches for was read: the same guarantee as
// readJournalMode per record, without one directory fsync per record (on
// ext4 every directory fsync forces a full journal commit). The records are
// read in name order, as os.ReadDir returned them.
func scanJournalAt(ctx context.Context, dir *os.File, allowEmpty, durable bool, scope journalScope) (*journalRecords, error) {
	names, e := listJournalAt(dir, operationsJournalEntries+1)
	if e != nil {
		return nil, e
	}
	if (!allowEmpty && len(names) == 0) || len(names) > operationsJournalEntries {
		return nil, ErrRecoveryRequired
	}
	sort.Strings(names)
	receipts := map[string]Receipt{}
	fences := map[string]FenceReceipt{}
	intents := map[string]intent{}
	for _, name := range names {
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		var key string
		if strings.HasSuffix(name, ".fence.json") {
			key = strings.TrimSuffix(name, ".fence.json")
			var f FenceReceipt
			b, e := readJournalAt(dir, name, durable)
			if e != nil || decode(b, &f) != nil || !f.Valid() || f.OperationID != key {
				return nil, ErrRecoveryRequired
			}
			fences[key] = f
		} else if strings.HasSuffix(name, ".intent.json") {
			key = strings.TrimSuffix(name, ".intent.json")
			var i intent
			b, e := readJournalAt(dir, name, durable)
			if e != nil || decode(b, &i) != nil || i.OperationID != key || !operationPattern.MatchString(key) || !digestPattern.MatchString(i.ProfileSHA256) || i.StartedAt.IsZero() {
				return nil, ErrRecoveryRequired
			}
			intents[key] = i
		} else if strings.HasSuffix(name, ".receipt.json") {
			key = strings.TrimSuffix(name, ".receipt.json")
			var r Receipt
			b, e := readJournalAt(dir, name, durable)
			if e != nil || decode(b, &r) != nil || r.OperationID != key || !operationPattern.MatchString(key) || (r.Version != 1 && r.Version != 2) || r.Scope != "linux_smoke_only" || r.Ready || !r.Evidence.CleanupVerified || !digestPattern.MatchString(r.ProfileSHA256) || r.StartedAt.IsZero() || !r.CompletedAt.After(r.StartedAt) {
				return nil, ErrRecoveryRequired
			}
			if r.Version == 2 && (r.HostGeneration == nil || !r.HostGeneration.valid() || r.GenerationSHA256 != r.HostGeneration.hash() || r.ProfileSHA256 != r.HostGeneration.ProfileSHA256) {
				return nil, ErrRecoveryRequired
			}
			if r.Version == 1 && (r.HostGeneration != nil || r.GenerationSHA256 != "") {
				return nil, ErrRecoveryRequired
			}
			receipts[key] = r
		} else {
			return nil, ErrRecoveryRequired
		}
	}
	if durable && len(names) > 0 {
		if e := syncJournalDir(dir); e != nil {
			return nil, e
		}
	}
	for key, i := range intents {
		r, ok := receipts[key]
		if !ok || r.ProfileSHA256 != i.ProfileSHA256 || !r.StartedAt.Equal(i.StartedAt) || r.GenerationSHA256 != i.GenerationSHA256 {
			return nil, ErrRecoveryRequired
		}
	}
	retiring := map[string]bool{}
	for key := range receipts {
		if _, ok := intents[key]; !ok {
			if scope != laneJournal {
				return nil, ErrRecoveryRequired
			}
			retiring[key] = true
		}
	}

	for key := range fences {
		if _, ok := intents[key]; ok {
			return nil, ErrRecoveryRequired
		}
		if _, ok := receipts[key]; ok {
			return nil, ErrRecoveryRequired
		}
	}
	return &journalRecords{receipts, fences, retiring}, nil
}
