package serviceinstall

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func checkTerminalExit(t *testing.T, data *os.File, ev terminalExitEvidence, boundary string) {
	t.Helper()
	review, err := parseUpgradeReport(ev.Terminal)
	journalOK(t, err)
	if !review.matchesReceipt(string(ev.Receipt)) {
		t.Fatal("terminal does not bind the completed receipt")
	}
	live, ack := ev.Pending, ev.Ack
	stage := map[string][]byte{}
	clean := false
	switch boundary {
	case "receipt_sync":
	case "written", "file_sync", "stage_sync":
		stage["marker"] = ev.Terminal
	case "exchanged", "exchange_state_sync", "exchange_stage_sync":
		live, stage["marker"] = ev.Terminal, ev.Pending
	case "retired", "retire_state_sync", "retire_stage_sync":
		live, ack = ev.Terminal, nil
		stage["marker"], stage["ack"] = ev.Pending, ev.Ack
	case "cleaned", "cleanup_sync":
		live, ack, clean = ev.Terminal, nil, true
	default:
		t.Fatal("unknown terminal boundary")
	}
	inventory := func() {
		t.Helper()
		for _, dirName := range []string{"service-agent", terminalStageName} {
			dir, err := os.Open(filepath.Join(data.Name(), dirName))
			journalOK(t, err)
			defer dir.Close()
			want := stage
			if dirName == "service-agent" {
				want = map[string][]byte{upgradeReportMarkerName: live, nodeHealthAckName: ack, nodeHealthAckName + ".tmp": nil}
			} else {
				names, err := journalNames(dir, len(stage))
				journalOK(t, err)
				if len(names) != len(stage) {
					t.Fatal("incomplete terminal staging inventory")
				}
			}
			for name, raw := range want {
				if raw == nil {
					if !upgradeAgentRecordAbsent(dir, name) {
						t.Fatalf("unexpected %s/%s", dirName, name)
					}
					continue
				}
				f, err := os.Open(filepath.Join(dir.Name(), name))
				journalOK(t, err)
				defer f.Close()
				if !terminalFileMatches(dir, name, f, raw) {
					t.Fatalf("changed %s/%s", dirName, name)
				}
			}
		}
	}
	before, err := scanUpgradeRecords(data)
	journalOK(t, err)
	if len(before.attempts) != 1 || before.records[before.attempts[0]]["receipt.json"] != string(ev.Receipt) {
		t.Fatal("missing or changed completed attempt")
	}
	inventory()
	if s, err := scanUpgradeJournal(data, nil); s != nil || !errors.Is(err, ErrRecoveryRequired) {
		t.Fatalf("ordinary replay: %v", err)
	}
	s, err := scanUpgradeJournal(data, &review)
	if clean {
		journalOK(t, err)
		if s == nil || !reflect.DeepEqual(s.records, before.records) {
			t.Fatal("review returned different records")
		}
	} else if s != nil || !errors.Is(err, ErrRecoveryRequired) {
		t.Fatalf("premature terminal review: %v", err)
	}
	after, err := scanUpgradeRecords(data)
	journalOK(t, err)
	if !reflect.DeepEqual(before, after) {
		t.Fatal("review changed journal")
	}
	inventory()
}
