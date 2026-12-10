//go:build linux

package hostruntime

// SEC-90 slice 5a: the smoke operations journal as durable sequences of the
// M5-05 journal fault matrices ("smoke-run" and "smoke-fence"), opt-in
// (hjOptInSequences: they run only when SHAPEBOX_HJ_SEQUENCES names them, so
// the CI lanes keep their partition). The control plane's lookup before a
// retry is a durable scan of the journal (Lookup itself reads without
// barriers, so a record it returns may still be only in the page cache). smoke-run runs a new operation in a journal that already
// holds a completed one and a fence: the durable scan, the exclusive intent
// and the exclusive receipt. smoke-fence fences an operation in a workspace
// without a journal: the journal's creation and its workspace barrier, then
// the exclusive fence. The builders use only functions the base already
// had, so the same sequences run on the base (path form) and on the slice
// (descriptor form) and their counts compare.

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
)

func hjSmokeProfile(t *testing.T) (Profile, *fakeRunner) {
	t.Helper()
	p, f := fixture(t)
	p.Workspace, _ = hjRootDir(t)
	return p, f
}

func hjSmokeRun(t *testing.T) *hjFixture {
	t.Helper()
	p, f := hjSmokeProfile(t)
	ctx := context.Background()
	if _, err := run(ctx, p, testID, f, fixedGeneration); err != nil {
		t.Fatal(err)
	}
	if _, err := fence(ctx, p, sec90ID(9000000), noFenceResidue); err != nil {
		t.Fatal(err)
	}
	id := sec90ID(9100000)
	digest := func(r Receipt) string { raw, _ := json.Marshal(r); return string(raw) }
	return &hjFixture{
		roots: []string{p.Workspace},
		attempt: func(bool) (string, error) {
			r, err := run(ctx, p, id, f, fixedGeneration)
			return digest(r), err
		},
		lookup: func() (string, bool, error) {
			j, err := scanJournal(ctx, filepath.Join(p.Workspace, "operations"), false, true, smokeJournal)
			if err != nil {
				return "", false, err
			}
			r, ok := j.Receipts[id]
			return digest(r), ok, nil
		},
		refused: hjRefusedRecovery,
	}
}

func hjSmokeFence(t *testing.T) *hjFixture {
	t.Helper()
	p, _ := hjSmokeProfile(t)
	ctx := context.Background()
	id := sec90ID(9200000)
	digest := func(f FenceReceipt) string { raw, _ := json.Marshal(f); return string(raw) }
	return &hjFixture{
		roots: []string{p.Workspace},
		attempt: func(bool) (string, error) {
			f, err := fence(ctx, p, id, noFenceResidue)
			return digest(f), err
		},
		lookup: func() (string, bool, error) {
			j, err := scanJournal(ctx, filepath.Join(p.Workspace, "operations"), false, true, smokeJournal)
			if err != nil {
				return "", false, err
			}
			f, ok := j.Fences[id]
			return digest(f), ok, nil
		},
		refused: hjRefusedRecovery,
	}
}

// hjOptInSequences run only when SHAPEBOX_HJ_SEQUENCES names them.
var hjOptInSequences = []hjSequence{
	{"smoke-run", hjSmokeRun},
	{"smoke-fence", hjSmokeFence},
}
