//go:build linux

package guestfilestream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

// BRW-80 follow-up: the quarantine is pruned on a fixed age policy, and only
// for transfers the journal no longer holds or holds as released.

// plantEvidence writes evidence (and, with data, the moved entry) for id as
// recovery would have at the given time. It returns the quarantine base name.
func plantEvidence(t *testing.T, root, id, kind, entry string, raw []byte, data bool, at time.Time) string {
	t.Helper()
	q := filepath.Join(root, QuarantineDirectory, id)
	if err := os.MkdirAll(q, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(root, QuarantineDirectory), 0700); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	label := entry
	if label == "" {
		label = "transfer"
	}
	base := kind + "." + label + "." + digest[:16]
	b, err := json.Marshal(RecoveryEvidence{Version: 1, TransferID: id, Entry: entry, Kind: kind, Size: int64(len(raw)), ContentSHA256: digest, RecordedAt: at.UTC()})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(q, base+".json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	if data {
		if err = os.WriteFile(filepath.Join(q, base), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return base
}
func quarantined(t *testing.T, root string) []string {
	t.Helper()
	return names(t, filepath.Join(root, QuarantineDirectory))
}
func aged() time.Time { return time.Now().Add(-QuarantineRetention - time.Hour) }

// The sweep prunes aged evidence of a transfer that left the journal and of a
// released one, never of a transfer still held as uncertain, and never young
// evidence.
func TestSweepPrunesAgedQuarantineOfFinishedTransfers(t *testing.T) {
	e, root := engineFixture(t)
	ctx := context.Background()
	data := []byte("abc")

	gone := engineCommand("1", data)
	setFault(t, func(s string, n int) (int, error) {
		if s == "intent.json:write" {
			return n / 2, errStop
		}
		return -1, nil
	})
	if _, err := e.Prepare(ctx, gone); !errors.Is(err, errStop) {
		t.Fatal(err)
	}
	fault = nil
	if err := e.Sweep(ctx, gone.ExpiresAt.Add(Retention)); err != nil {
		t.Fatal(err)
	}
	if exists(journalDir(root, gone.TransferID)) || len(evidenceKinds(t, root, gone.TransferID)) != 2 {
		t.Fatal("crashed transfer not recovered", evidenceKinds(t, root, gone.TransferID))
	}

	released := engineCommand("2", data)
	preparedPut(t, e, released, data)
	setFault(t, func(s string, n int) (int, error) {
		if s == "release.json:write" {
			return n / 2, errStop
		}
		return -1, nil
	})
	if _, err := e.Release(ctx, released); !errors.Is(err, errStop) {
		t.Fatal(err)
	}
	fault = nil
	receipt, err := e.Release(ctx, released)
	if err != nil {
		t.Fatal(err)
	}
	if got := evidenceKinds(t, root, released.TransferID); !reflect.DeepEqual(got, []string{RecoveryTornPending + ":release.json.pending"}) {
		t.Fatal("released evidence", got)
	}

	held := engineCommand("3", data)
	tornCommitAfterPublish(t, e, root, held, data)

	if err = e.Sweep(ctx, time.Now().Add(time.Hour)); !errors.Is(err, ErrUncertain) {
		t.Fatal("sweep beside an uncertain commit", err)
	}
	if got := quarantined(t, root); !reflect.DeepEqual(got, []string{gone.TransferID, released.TransferID, held.TransferID}) {
		t.Fatal("young evidence pruned", got)
	}

	if err = e.Sweep(ctx, time.Now().Add(QuarantineRetention+time.Hour)); !errors.Is(err, ErrUncertain) {
		t.Fatal("sweep beside an uncertain commit", err)
	}
	if got := quarantined(t, root); !reflect.DeepEqual(got, []string{held.TransferID}) {
		t.Fatal("aged evidence of finished transfers kept, or evidence of a held one pruned", got)
	}
	if st, err := e.Lookup(ctx, released); err != nil || st.State != "released" || *st.Receipt != receipt {
		t.Fatal("released receipt lost", st, err)
	}
	var j *JournalError
	if _, err = e.Commit(ctx, held, tornCommitDescriptor(t, held, data)); !errors.As(err, &j) || j.TransferID != held.TransferID || j.Kind != JournalInconsistent {
		t.Fatal("held transfer advanced after the prune", err)
	}
}

// tornCommitAfterPublish leaves c published to the workspace with its
// commit.json torn and quarantined: the journal is inconsistent.
func tornCommitAfterPublish(t *testing.T, e *Engine, root string, c Command, data []byte) {
	t.Helper()
	ctx := context.Background()
	d := preparedPut(t, e, c, data)
	setFault(t, func(s string, n int) (int, error) {
		if s == "committed.json:create" {
			return -1, errStop
		}
		return -1, nil
	})
	if _, err := e.Commit(ctx, c, d); !errors.Is(err, ErrUncertain) {
		t.Fatal("commit after publish", err)
	}
	fault = nil
	if !exists(filepath.Join(root, "workspace", c.Name)) {
		t.Fatal("publish did not happen")
	}
	if err := os.WriteFile(filepath.Join(journalDir(root, c.TransferID), "commit.json"), []byte(`{"command":`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Lookup(ctx, c); !errors.Is(err, ErrUncertain) {
		t.Fatal("torn commit after publish", err)
	}
}
func tornCommitDescriptor(t *testing.T, c Command, data []byte) Descriptor {
	t.Helper()
	return descriptor(c, int64(len(data)), c.ContentSHA256)
}

// A quarantine that holds evidence of MaxTransfers transfers refuses new
// recovery (quarantine_full), which blocks new transfers on the machine. Once
// that evidence has aged, the sweep prunes it and recovery resumes. Young
// evidence stays.
func TestQuarantineFullRecoversAfterPrune(t *testing.T) {
	e, root := engineFixture(t)
	ctx := context.Background()
	data := []byte("abc")
	c := engineCommand("1", data)
	d := preparedPut(t, e, c, data)
	if _, err := e.Commit(ctx, c, d); err != nil {
		t.Fatal(err)
	}
	young := strings.Repeat("e", 32)
	plantEvidence(t, root, young, RecoveryEmptyTransfer, "", nil, false, time.Now())
	for i := 1; i < MaxTransfers; i++ {
		id := strings.Repeat("0", 28) + strings.Repeat("0", 4-len(itoa(i))) + itoa(i)
		plantEvidence(t, root, id, RecoveryTornPending, "intent.json.pending", []byte(`{"comm`+itoa(i)), true, aged())
	}
	pending := filepath.Join(journalDir(root, c.TransferID), "release.json.pending")
	if err := os.WriteFile(pending, []byte(`{"comm`), 0600); err != nil {
		t.Fatal(err)
	}
	next := engineCommand("2", data)
	next.Name = "next.bin"
	var j *JournalError
	if _, err := e.Prepare(ctx, next); !errors.As(err, &j) || j.Kind != JournalQuarantine {
		t.Fatal("full quarantine", err)
	}
	if err := e.Sweep(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := quarantined(t, root); !reflect.DeepEqual(got, []string{young}) {
		t.Fatal("prune", len(got))
	}
	// A fresh command: planting 1024 transfers' evidence can outlast the
	// first one's lifetime under -race.
	next = engineCommand("2", data)
	next.Name = "next.bin"
	if _, err := e.Prepare(ctx, next); err != nil {
		t.Fatal("machine still blocked after the prune", err)
	}
	if exists(pending) || !reflect.DeepEqual(evidenceKinds(t, root, c.TransferID), []string{RecoveryTornPending + ":release.json.pending"}) {
		t.Fatal("torn entry not recovered after the prune")
	}
}

// Policy: prune only a transfer that is absent from the journal or released.
// A live, committed or unreadable transfer keeps its evidence however old.
func TestQuarantinePruneKeepsEvidenceOfUnfinishedTransfers(t *testing.T) {
	ctx := context.Background()
	data := []byte("abc")
	for _, state := range []string{"prepared", "committed", "unreadable", "unreadable-intent", "foreign-intent", "absent", "released"} {
		t.Run(state, func(t *testing.T) {
			e, root := engineFixture(t)
			c := engineCommand("1", data)
			if state != "absent" {
				d := preparedPut(t, e, c, data)
				switch state {
				case "committed", "released":
					if _, err := e.Commit(ctx, c, d); err != nil {
						t.Fatal(err)
					}
					if state == "released" {
						if _, err := e.Release(ctx, c); err != nil {
							t.Fatal(err)
						}
					}
				case "unreadable":
					if err := os.WriteFile(filepath.Join(journalDir(root, c.TransferID), "stray"), nil, 0600); err != nil {
						t.Fatal(err)
					}
				case "unreadable-intent", "foreign-intent":
					raw := []byte("not json")
					if state == "foreign-intent" {
						other := engineCommand("2", data)
						b, err := json.Marshal(diskRecord{Command: other})
						if err != nil {
							t.Fatal(err)
						}
						raw = b
					}
					intent := filepath.Join(journalDir(root, c.TransferID), "intent.json")
					if err := os.Remove(intent); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(intent, raw, 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			plantEvidence(t, root, c.TransferID, RecoveryTornRecord, "release.json", []byte(`{"co`), true, aged())
			before := tree(t, root)
			if err := e.pruneQuarantine(ctx, time.Now()); err != nil {
				t.Fatal(err)
			}
			got := quarantined(t, root)
			if state == "absent" || state == "released" {
				if len(got) != 0 {
					t.Fatal("finished transfer's aged evidence kept", got)
				}
				return
			}
			if !reflect.DeepEqual(tree(t, root), before) {
				t.Fatal("evidence of an unfinished transfer pruned", got)
			}
		})
	}
}

// Anything the prune does not recognise keeps the whole transfer's evidence
// and is reported typed; other transfers are still pruned. Two transfers are
// bad, so a prune that stops at the first one (directory order is not sorted)
// fails.
func TestQuarantinePruneFailsClosedOnUnexpectedContent(t *testing.T) {
	ctx := context.Background()
	id := strings.Repeat("1", 32)
	other := strings.Repeat("2", 32)
	bad := strings.Repeat("3", 32)
	cases := map[string]func(t *testing.T, q string){
		"data-without-evidence": func(t *testing.T, q string) {
			if err := os.WriteFile(filepath.Join(q, RecoveryTornRecord+".commit.json.0123456789abcdef"), []byte("{"), 0600); err != nil {
				t.Fatal(err)
			}
		},
		"foreign-evidence": func(t *testing.T, q string) {
			raw, _ := os.ReadFile(filepath.Join(q, evidenceFile(t, q)))
			if err := os.WriteFile(filepath.Join(q, evidenceFile(t, q)), bytes.Replace(raw, []byte(filepath.Base(q)), []byte(strings.Repeat("4", 32)), 1), 0600); err != nil {
				t.Fatal(err)
			}
		},
		"renamed-evidence": func(t *testing.T, q string) {
			n := evidenceFile(t, q)
			if err := os.Rename(filepath.Join(q, n), filepath.Join(q, RecoveryTornRecord+".intent.json.0000000000000000.json")); err != nil {
				t.Fatal(err)
			}
		},
		"renamed-pair": func(t *testing.T, q string) {
			n, _ := strings.CutSuffix(evidenceFile(t, q), ".json")
			to := strings.Replace(n, ".commit.json.", ".release.json.", 1)
			if err := os.Rename(filepath.Join(q, n), filepath.Join(q, to)); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(filepath.Join(q, n+".json"), filepath.Join(q, to+".json")); err != nil {
				t.Fatal(err)
			}
		},
		"unreadable-evidence": func(t *testing.T, q string) {
			if err := os.WriteFile(filepath.Join(q, RecoveryTornRecord+".intent.json.0000000000000000.json"), []byte("{"), 0600); err != nil {
				t.Fatal(err)
			}
		},
		"odd-scratch": func(t *testing.T, q string) {
			if err := os.WriteFile(filepath.Join(q, "evidence.json.pending"), []byte("{"), 0600); err != nil {
				t.Fatal(err)
			}
		},
		"unknown-label": func(t *testing.T, q string) {
			if err := os.WriteFile(filepath.Join(q, RecoveryTornRecord+".stray.0000000000000000.json.pending"), []byte("{"), 0600); err != nil {
				t.Fatal(err)
			}
		},
		"moved-entry-changed": func(t *testing.T, q string) {
			n, _ := strings.CutSuffix(evidenceFile(t, q), ".json")
			if err := os.WriteFile(filepath.Join(q, n), []byte(`{"x`), 0600); err != nil {
				t.Fatal(err)
			}
		},
		"moved-entry-linked": func(t *testing.T, q string) {
			n, _ := strings.CutSuffix(evidenceFile(t, q), ".json")
			if err := os.Link(filepath.Join(q, n), filepath.Join(q, "..", "..", "link-"+filepath.Base(q))); err != nil {
				t.Fatal(err)
			}
		},
		"data-for-dataless-kind": func(t *testing.T, q string) {
			sum := sha256.Sum256(nil)
			digest := hex.EncodeToString(sum[:])
			base := plantEvidence(t, filepath.Dir(filepath.Dir(q)), filepath.Base(q), RecoveryEmptyTransfer, "", nil, false, aged())
			if err := os.WriteFile(filepath.Join(q, base), nil, 0600); err != nil || !strings.HasSuffix(base, digest[:16]) {
				t.Fatal(err)
			}
		},
		"oversized-record-evidence": func(t *testing.T, q string) {
			plantEvidence(t, filepath.Dir(filepath.Dir(q)), filepath.Base(q), RecoveryTornRecord, "release.json", bytes.Repeat([]byte("r"), MaxMetadataBytes+1), false, aged())
		},
		"kind-for-another-entry": func(t *testing.T, q string) {
			plantEvidence(t, filepath.Dir(filepath.Dir(q)), filepath.Base(q), RecoveryTornRecord, "payload", []byte(`{"p`), true, aged())
		},
		"pending-kind-for-final-record": func(t *testing.T, q string) {
			plantEvidence(t, filepath.Dir(filepath.Dir(q)), filepath.Base(q), RecoveryTornPending, "release.json", []byte(`{"r`), true, aged())
		},
		"final-kind-for-pending-record": func(t *testing.T, q string) {
			plantEvidence(t, filepath.Dir(filepath.Dir(q)), filepath.Base(q), RecoveryTornRecord, "release.json.pending", []byte(`{"r`), true, aged())
		},
		"named-empty-transfer": func(t *testing.T, q string) {
			plantEvidence(t, filepath.Dir(filepath.Dir(q)), filepath.Base(q), RecoveryEmptyTransfer, "transfer", nil, false, aged())
		},
		"empty-transfer-with-bytes": func(t *testing.T, q string) {
			plantEvidence(t, filepath.Dir(filepath.Dir(q)), filepath.Base(q), RecoveryEmptyTransfer, "", []byte("x"), false, aged())
		},
		"directory": func(t *testing.T, q string) {
			if err := os.Mkdir(filepath.Join(q, "nested"), 0700); err != nil {
				t.Fatal(err)
			}
		},
		"symlink": func(t *testing.T, q string) {
			if err := os.Symlink("/etc/passwd", filepath.Join(q, "link")); err != nil {
				t.Fatal(err)
			}
		},
		"open-directory": func(t *testing.T, q string) {
			if err := os.Chmod(q, 0755); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, plant := range cases {
		t.Run(name, func(t *testing.T) {
			e, root := engineFixture(t)
			plantEvidence(t, root, id, RecoveryTornRecord, "commit.json", []byte(`{"c`), true, aged())
			plantEvidence(t, root, other, RecoveryTornRecord, "commit.json", []byte(`{"c`), true, aged())
			plantEvidence(t, root, bad, RecoveryTornRecord, "commit.json", []byte(`{"c`), true, aged())
			before := map[string]map[string]string{}
			for _, v := range []string{id, bad} {
				q := filepath.Join(root, QuarantineDirectory, v)
				plant(t, q)
				before[v] = tree(t, q)
			}
			err := e.pruneQuarantine(ctx, time.Now())
			reported := []string{}
			for _, x := range joined(err) {
				var j *JournalError
				if !errors.As(x, &j) || !IsJournalRepair(x) {
					t.Fatal("unexpected quarantine content not reported typed", x)
				}
				reported = append(reported, j.TransferID)
			}
			sort.Strings(reported)
			if !reflect.DeepEqual(reported, []string{id, bad}) {
				t.Fatal("bad transfers reported", reported, err)
			}
			for _, v := range []string{id, bad} {
				if !reflect.DeepEqual(tree(t, filepath.Join(root, QuarantineDirectory, v)), before[v]) {
					t.Fatal("unexpected quarantine content changed")
				}
			}
			if got := quarantined(t, root); !reflect.DeepEqual(got, []string{id, bad}) {
				t.Fatal("one bad transfer stopped the prune", got)
			}
		})
	}
	t.Run("top-level", func(t *testing.T) {
		e, root := engineFixture(t)
		plantEvidence(t, root, other, RecoveryTornRecord, "commit.json", []byte(`{"c`), true, aged())
		junk := filepath.Join(root, QuarantineDirectory, "junk")
		if err := os.WriteFile(junk, nil, 0600); err != nil {
			t.Fatal(err)
		}
		var j *JournalError
		if err := e.pruneQuarantine(ctx, time.Now()); !errors.As(err, &j) || j.Kind != JournalUnknownEntry {
			t.Fatal("junk in the quarantine", err)
		}
		if got := quarantined(t, root); !reflect.DeepEqual(got, []string{"junk"}) {
			t.Fatal("prune", got)
		}
	})
	t.Run("evidence-scratch", func(t *testing.T) {
		e, root := engineFixture(t)
		base := plantEvidence(t, root, id, RecoveryTornRecord, "commit.json", []byte(`{"c`), true, aged())
		if err := os.WriteFile(filepath.Join(root, QuarantineDirectory, id, RecoveryTornPending+".intent.json.pending.0000000000000000.json.pending"), []byte("{"), 0600); err != nil || base == "" {
			t.Fatal(err)
		}
		if err := e.pruneQuarantine(ctx, time.Now()); err != nil {
			t.Fatal("interrupted evidence write blocks the prune", err)
		}
		if got := quarantined(t, root); len(got) != 0 {
			t.Fatal("prune", got)
		}
	})
	t.Run("young-beside-aged", func(t *testing.T) {
		e, root := engineFixture(t)
		plantEvidence(t, root, id, RecoveryTornRecord, "commit.json", []byte(`{"c`), true, aged())
		plantEvidence(t, root, id, RecoveryTornPending, "release.json.pending", []byte(`{"r`), true, time.Now())
		q := filepath.Join(root, QuarantineDirectory)
		before := tree(t, q)
		if err := e.pruneQuarantine(ctx, time.Now()); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(tree(t, q), before) {
			t.Fatal("transfer with young evidence pruned")
		}
		if err := e.pruneQuarantine(ctx, time.Now().Add(QuarantineRetention+time.Hour)); err != nil {
			t.Fatal(err)
		}
		if got := quarantined(t, root); len(got) != 0 {
			t.Fatal("aged transfer kept", got)
		}
	})
}

// Recovery writes new evidence for a transfer only while its quarantine holds
// fewer than maxQuarantineEntries entries, and moves at most one entry per
// evidence record, so one transfer's quarantine holds up to
// 2*maxQuarantineEntries entries. Every reader must accept that many. Here 31
// entries (15 evidence and moved pairs, and one orphan payload's evidence)
// become 33 when one more torn entry is recovered: Lookup, Release and the
// prune still work.
func TestQuarantineReadersAcceptEveryEntryRecoveryWrites(t *testing.T) {
	e, root := engineFixture(t)
	ctx := context.Background()
	data := []byte("abc")
	c := engineCommand("1", data)
	preparedPut(t, e, c, data)
	for i := 0; i < maxQuarantineEntries/2-1; i++ {
		plantEvidence(t, root, c.TransferID, RecoveryTornPending, "release.json.pending", []byte(`{"r`+itoa(i)), true, aged())
	}
	plantEvidence(t, root, c.TransferID, RecoveryOrphanPayload, "payload", []byte("lost"), false, aged())
	q := filepath.Join(root, QuarantineDirectory, c.TransferID)
	if n := len(names(t, q)); n != maxQuarantineEntries-1 {
		t.Fatal("planted entries", n)
	}
	if err := os.WriteFile(filepath.Join(journalDir(root, c.TransferID), "release.json.pending"), []byte(`{"torn`), 0600); err != nil {
		t.Fatal(err)
	}
	if st, err := e.Lookup(ctx, c); err != nil || st.State != "prepared" {
		t.Fatal("lookup beside a quarantine of 33 entries", st, err)
	}
	if n := len(names(t, q)); n != maxQuarantineEntries+1 {
		t.Fatal("quarantine entries", n)
	}
	if _, err := e.Release(ctx, c); err != nil {
		t.Fatal("release beside a quarantine of 33 entries", err)
	}
	if err := e.Sweep(ctx, time.Now().Add(QuarantineRetention+time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := quarantined(t, root); len(got) != 0 {
		t.Fatal("quarantine of 33 entries kept", got)
	}
}

// The prune removes the most one transfer's quarantine can hold
// (2*maxQuarantineEntries entries) and refuses, typed, anything larger.
func TestQuarantinePruneEntryBound(t *testing.T) {
	ctx := context.Background()
	id := strings.Repeat("1", 32)
	for _, over := range []bool{false, true} {
		t.Run(map[bool]string{false: "at-bound", true: "over-bound"}[over], func(t *testing.T) {
			e, root := engineFixture(t)
			for i := 0; i < maxQuarantineEntries; i++ {
				plantEvidence(t, root, id, RecoveryTornPending, "release.json.pending", []byte(`{"r`+itoa(i)), true, aged())
			}
			q := filepath.Join(root, QuarantineDirectory, id)
			if over {
				if err := os.WriteFile(filepath.Join(q, RecoveryTornPending+".intent.json.pending.0000000000000000.json.pending"), nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			before := tree(t, q)
			err := e.pruneQuarantine(ctx, time.Now())
			if !over {
				if err != nil || len(quarantined(t, root)) != 0 {
					t.Fatal("full quarantine of one transfer kept", err)
				}
				return
			}
			var j *JournalError
			if !errors.As(err, &j) || j.TransferID != id || j.Kind != JournalQuarantine || !reflect.DeepEqual(tree(t, q), before) {
				t.Fatal("quarantine over the bound", err)
			}
		})
	}
}
func joined(err error) []error {
	if err == nil {
		return nil
	}
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		return j.Unwrap()
	}
	return []error{err}
}
func evidenceFile(t *testing.T, q string) string {
	t.Helper()
	for _, n := range names(t, q) {
		if strings.HasSuffix(n, ".json") {
			return n
		}
	}
	t.Fatal("no evidence")
	return ""
}

// A crash at any prune step leaves a state the next prune finishes, and never
// leaves a moved entry without its evidence.
func TestQuarantinePruneCrashIsIdempotent(t *testing.T) {
	ctx := context.Background()
	id := strings.Repeat("1", 32)
	var steps []string
	{
		e, root := engineFixture(t)
		plantEvidence(t, root, id, RecoveryTornRecord, "commit.json", []byte(`{"c`), true, aged())
		plantEvidence(t, root, id, RecoveryEmptyTransfer, "", nil, false, aged())
		setFault(t, func(s string, n int) (int, error) { steps = append(steps, s); return -1, nil })
		if err := e.pruneQuarantine(ctx, time.Now()); err != nil {
			t.Fatal(err)
		}
		fault = nil
	}
	if len(steps) < 3 {
		t.Fatal("prune steps", steps)
	}
	for i := range steps {
		t.Run(itoa(i)+"-"+steps[i], func(t *testing.T) {
			e, root := engineFixture(t)
			base := plantEvidence(t, root, id, RecoveryTornRecord, "commit.json", []byte(`{"c`), true, aged())
			plantEvidence(t, root, id, RecoveryEmptyTransfer, "", nil, false, aged())
			n := 0
			setFault(t, func(s string, _ int) (int, error) {
				if n == i {
					n++
					return -1, errStop
				}
				n++
				return -1, nil
			})
			if err := e.pruneQuarantine(ctx, time.Now()); !errors.Is(err, errStop) {
				t.Fatal("crash", err)
			}
			fault = nil
			q := filepath.Join(root, QuarantineDirectory, id)
			if exists(filepath.Join(q, base)) && !exists(filepath.Join(q, base+".json")) {
				t.Fatal("moved entry left without evidence")
			}
			if err := e.pruneQuarantine(ctx, time.Now()); err != nil {
				t.Fatal("prune after crash", err)
			}
			if got := quarantined(t, root); len(got) != 0 {
				t.Fatal("prune after crash kept", got)
			}
		})
	}
}

// A commit.json torn after its payload was published is refused with a typed
// error that names the transfer and the record, on that transfer. Its payload
// has left staging, so it holds only itself: another transfer proceeds
// (BRW-80, owner decision 2026-12-05).
func TestRecoveryTornCommitAfterPublishIsTyped(t *testing.T) {
	e, root := engineFixture(t)
	ctx := context.Background()
	data := bytes.Repeat([]byte("p"), 4096)
	c := engineCommand("1", data)
	tornCommitAfterPublish(t, e, root, c, data)
	want := JournalError{TransferID: c.TransferID, Entry: "commit.json", Kind: JournalInconsistent}
	check := func(what string, err error) {
		t.Helper()
		var j *JournalError
		if !errors.As(err, &j) || *j != want || !IsJournalRepair(err) || !errors.Is(err, ErrUncertain) {
			t.Fatal(what, err)
		}
	}
	_, err := e.Lookup(ctx, c)
	check("lookup", err)
	_, err = e.Release(ctx, c)
	check("release", err)
	_, err = e.Commit(ctx, c, tornCommitDescriptor(t, c, data))
	check("commit", err)
	_, err = e.Write(ctx, c, io.NopCloser(bytes.NewReader(data)))
	check("write", err)
	check("sweep", e.Sweep(ctx, c.ExpiresAt.Add(Retention)))
	next := engineCommand("2", data)
	next.Name = "next.bin"
	if _, err = e.Prepare(ctx, next); err != nil {
		t.Fatal("prepare of another transfer", err)
	}
	_, err = e.Prepare(ctx, c)
	check("prepare of the uncertain transfer", err)
	if !exists(filepath.Join(root, "workspace", c.Name)) || !exists(journalDir(root, c.TransferID)) {
		t.Fatal("uncertain commit not held")
	}
}

// Only a quarantined commit.json is reported as the inconsistent record: a
// different torn final record after the publish is reported inconsistent for
// the whole transfer rather than naming the wrong entry.
func TestRecoveryOtherTornFinalAfterPublishIsNotCommit(t *testing.T) {
	e, root := engineFixture(t)
	ctx := context.Background()
	data := bytes.Repeat([]byte("p"), 4096)
	c := engineCommand("1", data)
	d := preparedPut(t, e, c, data)
	setFault(t, func(s string, n int) (int, error) {
		if s == "committed.json:create" {
			return -1, errStop
		}
		return -1, nil
	})
	if _, err := e.Commit(ctx, c, d); !errors.Is(err, ErrUncertain) {
		t.Fatal("commit after publish", err)
	}
	fault = nil
	if err := os.WriteFile(filepath.Join(journalDir(root, c.TransferID), "prepared.json"), []byte(`{"command":`), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := e.Lookup(ctx, c)
	var j *JournalError
	if !errors.Is(err, ErrUncertain) || !errors.As(err, &j) || *j != (JournalError{c.TransferID, "", JournalInconsistent}) {
		t.Fatal("torn prepared.json after publish", err)
	}
	if got := evidenceKinds(t, root, c.TransferID); !reflect.DeepEqual(got, []string{RecoveryTornRecord + ":prepared.json"}) {
		t.Fatal("evidence", got)
	}
}
