package serviceinstall

import (
	"context"
	"maps"
	"slices"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// Independently read the prefix, journal and live samples. The observer
// clock encloses the writer's window and never shares its exact timestamps.
func watchLegacyRestart(t *testing.T, fault string, r *restoredSwap, in upgradeCompletionInput, proof upgradeHistoricalProof, helper stoppedUpgradeUnits, units runningUpgradeUnits, w nodeJournalWindow, rows []map[string]string, starts *int, marker func(string), cancel context.CancelFunc) (*legacyRestartObserver, func() rollbackWitnessEvidence) {
	t.Helper()
	snapshot, err := scanUpgradeRecords(in.stage.data)
	journalOK(t, err)
	records := snapshot.records[snapshot.attempts[len(snapshot.attempts)-1]]
	g := proof.Generation
	g.CgroupInode = units.cgroupInode
	e := upgradeCompletionEvidence{proof: proof, pins: in.pins, initial: in.initial, target: in.target, forms: r.forms, times: append(slices.Clone(in.prior), r.intentAt), generation: g.SHA256()}
	switch fault {
	case "watch_receipt":
		e.target.Ino++
	case "watch_prefix":
		records["rollback_intent.json"] += " "
	case "watch_form":
		e.forms.stamps[1] = maps.Clone(e.forms.stamps[1])
		key := unitPath(helperUnitName)
		stamp := e.forms.stamps[1][key]
		stamp.Ino++
		e.forms.stamps[1][key] = stamp
	case "watch_times":
		e.times[0] = e.times[0].Add(-1)
	}
	independent := make([]map[string]string, len(rows))
	for i, row := range rows {
		independent[i] = maps.Clone(row)
	}
	switch fault {
	case "watch_anchor":
		independent[0]["MESSAGE"] = "Different prior stop"
	case "watch_journal":
		independent[3]["__MONOTONIC_TIMESTAMP"] = "61000000"
	case "watch_generation":
		g.CgroupInode++
	}
	var retained rollbackWitnessEvidence
	var buffer []byte
	var anchors, reads, observations, probes, samples, saves int
	observer := &legacyRestartObserver{
		source: legacyNodeSource{in.initial.ManifestSHA256, proof.Installed.Agent.SHA256},
		helper: helper, evidence: e, records: records,
		reader: nodeHealthReader{
			clock: func() (uint64, error) {
				samples++
				switch samples {
				case 1:
					return w.from - 1, nil
				case 2:
					if fault == "watch_dispatch" {
						return w.from - 1, nil
					}
					return w.from + 2, nil
				}
				if fault == "watch_expired" || fault == "watch_late_clock" && saves > 0 {
					return w.from + nodeHealthLimit, nil
				}
				return w.until + 2, nil
			},
			read: func(step context.Context, cursor string) ([]byte, error) {
				if cursor == "" {
					anchors++
					if *starts != 0 {
						t.Fatal("observer captured anchor after start")
					}
					return encodeHealthJournal(t, independent[:1]), nil
				}
				reads++
				if _, ok := step.Deadline(); !ok || cursor != w.cursor || observations != 1 || *starts != 1 {
					t.Fatal("observer journal outside process samples")
				}
				buffer = encodeHealthJournal(t, independent)
				return buffer, nil
			},
		},
		live: runningReportReview{
			observe: func(step context.Context, p Plan, digest string) (runningUpgradeUnits, error) {
				observations++
				if _, ok := step.Deadline(); !ok || digest != helper.process.digest || p.Digest != proof.Installed.Digest || *starts != 1 {
					t.Fatal("unexpected observer service sample")
				}
				if fault == "watch_process" && observations == 2 {
					units.nodeProcess.start++
				}
				return units, nil
			},
			generation: func(step context.Context, pid int) (hostruntime.GenerationObservation, error) {
				probes++
				if _, ok := step.Deadline(); !ok || pid != helper.process.pid {
					t.Fatal("unexpected observer generation probe")
				}
				return hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: g, SHA256: g.SHA256()}, nil
			},
		},
		retain: func(step context.Context, got rollbackWitnessEvidence) error {
			saves++
			if _, ok := step.Deadline(); !ok || saves != 1 || r.verified != nil || anchors != 1 || reads != 1 || observations != 2 || probes != 1 {
				t.Fatal("premature observer retention")
			}
			retained = got
			switch fault {
			case "watch_retain":
				return ErrRecoveryRequired
			case "watch_late_marker":
				marker(upgradeReportMarkerName)
			case "watch_late_cancel":
				cancel()
			}
			return nil
		},
	}
	return observer, func() rollbackWitnessEvidence {
		clear(buffer)
		want := 0
		switch fault {
		case "swap", "candidate", "watch_retain", "watch_late_marker", "watch_late_cancel", "watch_late_clock":
			want = 1
		}
		if saves != want || anchors != 1 {
			t.Fatal("unexpected observer capture", anchors, saves, want)
		}
		return retained
	}
}
