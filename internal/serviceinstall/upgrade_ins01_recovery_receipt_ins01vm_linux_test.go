//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && ins01crash && !ins01rollback && !ins01fleet

package serviceinstall

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Real signed source and target fixtures, locked DATA, journal appends and
// fsyncs. No systemd jobs, live control plane or installed selector.
func TestINS01CrashReceipt(t *testing.T) {
	t.Setenv("TMPDIR", rootFixture(t))
	for _, name := range []string{"success", "seven", "nine", "lost-time", "wrong-inode", "wrong-link", "different-source",
		"wrong-confirmation", "journal-window", "lost-guard", "network", "process", "sync", "after-sync", "copied", "pending",
		"journal-changed", "journal-expired", "journal-extra", "journal-failure-after-sync"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			c := newConfiguredLockedCatalogFixture(t, "initial", func(f *upgradeFixture) {
				f.e.CertificateExpires = time.Now().UTC().Truncate(time.Second).Add(time.Hour)
			})
			n := 7
			if name == "seven" {
				n--
			} else if name == "nine" {
				n++
			}
			f := newModernObserverFixture(t, c, n)
			data := c.j.data
			r := &ins01CrashRestore{roots: &upgradeServiceRoots{data: data}, in: f.in, proof: f.proof, plan: f.plan,
				restored: f.r, source: f.source, original: runningUpgradeUnits{process: f.helper.process},
				held: func(context.Context) error {
					_, err := lockedUpgradeDataStamp(data)
					return err
				}}
			w := f.window
			raw := encodeHealthJournal(t, f.rows)
			at := time.Now().UTC()
			reads := 0
			reader := nodeHealthReader{
				clock: func() (uint64, error) {
					if name == "journal-expired" {
						return w.from + nodeHealthLimit, nil
					}
					return w.until + 1, nil
				},
				read: func(_ context.Context, cursor string) ([]byte, error) {
					if cursor != w.cursor {
						t.Fatal("lost pre-start journal cursor")
					}
					reads++
					rows := f.rows
					if name == "journal-changed" {
						rows[2]["MESSAGE"] = "different valid line"
					}
					if name == "journal-extra" || name == "journal-failure-after-sync" && reads == 2 {
						next := maps.Clone(rows[3])
						next["__CURSOR"] = healthJournalCursor(5)
						next["__MONOTONIC_TIMESTAMP"] = "62000001"
						next["MESSAGE"] = "agent running"
						if name == "journal-failure-after-sync" {
							next["MESSAGE"] = "node agent failed"
						}
						rows = append(rows, next)
					}
					return encodeHealthJournal(t, rows), nil
				},
			}
			hold := &modernRollbackHold{
				baseline: nodeHealthBaseline{bootID: w.bootID, plan: f.in.reviewed, cursor: w.cursor, digest: anchorDigest(raw), from: w.from},
				reader:   reader,
				dispatch: w.from, attempted: true, units: f.units, helper: f.helper, window: w, journal: string(raw),
				confirmation: upgradegrant.RollbackHeartbeatConfirmation{Registration: f.reg, Invocation: w.invocation, AcceptedAt: at},
			}
			s := &ins01CrashServices{Hold: hold, Registration: f.reg, Units: f.units, VerifiedAt: at}
			if !s.receiptHealth(r) {
				t.Fatal("invalid health fixture")
			}
			switch name {
			case "wrong-confirmation":
				hold.confirmation.Registration.Sequence++
			case "journal-window":
				hold.window.pid++
			}
			if name == "wrong-confirmation" || name == "journal-window" {
				if s.receiptHealth(r) {
					t.Fatal("accepted detached health")
				}
				return
			}
			tail, err := r.tail(ctx)
			if n != 7 {
				if err != ErrRecoveryRequired {
					t.Fatal("accepted normal settlement prefix")
				}
				return
			}
			journalOK(t, err)
			ino := f.units.cgroupInode
			switch name {
			case "lost-time":
				r.in.prior = r.in.prior[:6]
			case "wrong-inode":
				ino++
			case "wrong-link":
				s.Registration.RollbackIntentSHA256 = hash(nil)
			case "different-source":
				r.source.agent = hash(nil)
			}
			p, err := r.buildReceipt(tail, s.Registration, ino, at)
			switch name {
			case "lost-time", "wrong-inode", "wrong-link", "different-source":
				if err != ErrRecoveryRequired || p.raw != "" {
					t.Fatal("built from invalid evidence")
				}
				return
			}
			journalOK(t, err)
			if !p.result.valid() || p.result.Plan != f.in.reviewed || p.result.Generation != f.reg.Generation ||
				p.result.LastStage != f.reg.RollbackIntentSHA256 || p.result.Receipt != hash([]byte(p.raw)) ||
				!p.record.MatchesSwappedHistory() || p.record.Valid() {
				t.Fatal("incorrect crash receipt")
			}
			if _, _, accepted := decodeSettledReceipt(p.raw); accepted {
				t.Fatal("ordinary settlement accepted crash-only receipt")
			}
			e := f.evidence
			e.observed = at
			if b, err := e.interruptedReceipt(f.records, true, ino); err == nil || b != nil {
				t.Fatal("ordinary live writer accepted eight stages")
			}
			probes, samples, syncs := 0, 0, 0
			hold.live = runningReportReview{
				observe: func(context.Context, Plan, string) (runningUpgradeUnits, error) {
					samples++
					u := f.units
					if name == "process" && samples == 2 {
						u.nodeProcess.start++
					}
					return u, nil
				},
				generation: func(context.Context, int) (hostruntime.GenerationObservation, error) {
					probes++
					g := f.proof.Generation
					g.CgroupInode = ino
					return hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation",
						Generation: g, SHA256: g.SHA256(), RestrictedNetwork: name != "network"}, nil
				},
			}
			guard := func(step context.Context) error {
				if name == "lost-guard" || name == "after-sync" && syncs == 2 {
					return ErrRecoveryRequired
				}
				return r.held(step)
			}
			checked := func(step context.Context) error { return s.compareReceipt(step, r, guard, nil) }
			syncFile := func(file *os.File) error {
				syncs++
				if name == "sync" && syncs == 2 {
					return ErrRecoveryRequired
				}
				return file.Sync()
			}
			expected, err := scanUpgradeRecords(data)
			journalOK(t, err)
			written, marker, err := appendClosedRecord(ctx, f.in.stage, expected, p.dir, "receipt.json", []byte(p.raw),
				true, nil, checked, syncFile)
			left, scanErr := scanUpgradeRecords(data)
			journalOK(t, scanErr)
			switch name {
			case "lost-guard", "network", "process", "journal-changed", "journal-expired":
				if err == nil || syncs != 0 || !reflect.DeepEqual(left, f.r.journal) {
					t.Fatal("wrote with an invalid pre-publication sample")
				}
				return
			case "sync", "after-sync", "journal-failure-after-sync":
				if err == nil || written != nil || syncs != 2 || left.records[p.dir]["receipt.json"] != p.raw {
					t.Fatal("uncertain append was lost or reported as successful")
				}
				return
			}
			journalOK(t, err)
			if marker != nil || syncs != 2 || probes != 2 || samples != 4 || reads != 2 || !reflect.DeepEqual(left, written) ||
				!ins01ObservationExtends(data.Name(), f.r.journal, written) {
				t.Fatal("missing protected publication")
			}
			read := func() error { return p.readback(f.in.stage, f.agent, written) }
			journalOK(t, s.compareReceipt(ctx, r, guard, read))
			tail.Records = written.records[p.dir]
			if !f.in.pins.matchesSwappedHistory(f.in.settled, tail, f.in.initial, f.source, p.result.Receipt) {
				t.Fatal("independent archive comparison failed")
			}
			switch name {
			case "copied":
				path := filepath.Join(f.dir, "receipt.json")
				journalOK(t, exclusive(path+".new", []byte(p.raw), 0600))
				journalOK(t, os.Rename(path+".new", path))
			case "pending":
				journalOK(t, exclusive(c.j.pending, nil, 0600))
			default:
				return
			}
			if read() != ErrRecoveryRequired {
				t.Fatal("accepted an unpinned receipt or marker")
			}
		})
	}
}

func TestINS01CrashReceiptSingleUse(t *testing.T) {
	s := new(ins01CrashServices)
	r := &ins01CrashRestore{restored: new(restoredSwap)}
	for _, reason := range []string{"crash-receipt-input", "crash-receipt-consumed"} {
		out, why := s.settle(t.Context(), r)
		if out != (INS01Recovered{}) || out.valid() || why != reason || !r.restored.consumed {
			t.Fatal("invalid settlement retried or returned evidence")
		}
	}
}
