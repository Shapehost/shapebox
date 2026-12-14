package m1review

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

const journalBoot = "11111111-2222-3333-4444-555555555555"

func journalLine(usec int, source, message string) string {
	return fmt.Sprintf(`{"_BOOT_ID":"11111111222233334444555555555555","__MONOTONIC_TIMESTAMP":"%d",%s,"MESSAGE":%q}`+"\n", usec, source, message)
}

const (
	nodeSource    = `"_SYSTEMD_UNIT":"shapebox-node.service","_PID":"321"`
	helperSource  = `"_SYSTEMD_UNIT":"shapebox-helper.service"`
	managerSource = `"_PID":"1","_SYSTEMD_UNIT":"init.scope","UNIT":"shapebox-node.service"`
	revokedLine   = "node revoked by control plane; stopping"
	exitLine      = "shapebox-node.service: Main process exited, code=exited, status=77/NOPERMISSION"
)

func TestJournalCounts(t *testing.T) {
	raw := journalLine(999999, nodeSource, "Heartbeat accepted") +
		journalLine(1000000, nodeSource, revokedLine) +
		journalLine(1000000, nodeSource, "revocation detail: extra context") +
		journalLine(1200000, managerSource, "shapebox-node.service: Deactivated successfully.") +
		journalLine(2000000, managerSource, exitLine) +
		journalLine(2000001, nodeSource, "node agent failed: outside window")
	got, err := ParseJournal([]byte(raw), 0, journalBoot, time.Second, 2*time.Second)
	want := Journal{Complete: true, Revoked: 1, Exits: 1, Exit77: 1}
	if err != nil || got != want {
		t.Fatalf("got %+v, %v", got, err)
	}
	raw += journalLine(2100000, nodeSource, revokedLine+" extra") +
		journalLine(2200000, nodeSource, "Heartbeat accepted; continuing") +
		journalLine(2300000, helperSource, "node agent failed: unexpected stop") +
		journalLine(2400000, managerSource, "shapebox-node.service: Main process exited, code=exited, status=1/FAILURE") +
		journalLine(2500000, `"_PID":"1","UNIT":"shapebox-helper.service"`, "shapebox-helper.service: Scheduled restart job, restart counter is at 1.") +
		journalLine(2600000, managerSource, "shapebox-node.service: Start request repeated too quickly.")
	got, err = ParseJournal([]byte(raw), 0, journalBoot, time.Second, 3*time.Second)
	want = Journal{Complete: true, Revoked: 1, Exits: 2, Exit77: 1, Heartbeats: 1, Failures: 2, RestartCounter: 1, StartLimit: 1}
	if err != nil || got != want {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestJournalRefusesIncompleteInput(t *testing.T) {
	line := journalLine(1500000, nodeSource, revokedLine)
	reject := func(t *testing.T, raw string, rc int, boot string, from, until time.Duration) {
		t.Helper()
		got, err := ParseJournal([]byte(raw), rc, boot, from, until)
		if got != (Journal{}) || err != errJournal {
			t.Fatal("expected empty counts and fixed refusal")
		}
	}
	reject(t, line, 1, journalBoot, time.Second, 2*time.Second)
	reject(t, line, 0, "11111111222233334444555555555555", time.Second, 2*time.Second)
	reject(t, line, 0, journalBoot, 0, 2*time.Second)
	reject(t, line, 0, journalBoot, time.Second, time.Second)
	reject(t, line, 0, journalBoot, 1500000*time.Microsecond+1, 2*time.Second)
	reject(t, line, 0, journalBoot, time.Second, 1500000*time.Microsecond-1)
	for name, raw := range map[string]string{
		"empty":                    "",
		"missing newline":          strings.TrimSuffix(line, "\n"),
		"blank record":             line + "\n",
		"partial last entry":       line + "{\n",
		"duplicate name":           line + strings.Replace(line, "{", `{"MESSAGE":"sensitive",`, 1),
		"invalid UTF-8":            line + strings.Replace(line, revokedLine, "\xff", 1),
		"null":                     strings.Replace(line, `"`+revokedLine+`"`, "null", 1),
		"missing message":          strings.Replace(line, "MESSAGE", "OTHER", 1),
		"binary message":           strings.Replace(line, `"`+revokedLine+`"`, "[65]", 1),
		"multiline":                journalLine(1600000, nodeSource, "a\nb"),
		"partial stdout":           journalLine(1600000, nodeSource+`,"_LINE_BREAK":"line-max"`, revokedLine),
		"other boot":               strings.Replace(line, "11111111", "22222222", 1),
		"timestamp missing":        strings.Replace(line, "__MONOTONIC_TIMESTAMP", "OTHER", 1),
		"timestamp overflow":       strings.Replace(line, "1500000", "9223372036854776", 1),
		"timestamp malformed":      strings.Replace(line, "1500000", "01500000", 1),
		"out of order":             line + journalLine(1400000, nodeSource, revokedLine),
		"unrelated outside window": journalLine(500000, `"_SYSTEMD_UNIT":"other.service"`, "unrelated") + line,
		"too many lines":           strings.Repeat(line, maxJournalEntries+1),
		"line limit":               journalLine(1600000, nodeSource, strings.Repeat("x", maxJournalLine)),
		"byte limit":               strings.Repeat("x", maxJournalBytes) + "\n",
	} {
		t.Run(name, func(t *testing.T) { reject(t, raw, 0, journalBoot, time.Second, 2*time.Second) })
	}
}

func TestJournalAttribution(t *testing.T) {
	for name, raw := range map[string]string{
		"no unit":              journalLine(1000000, `"_PID":"20"`, revokedLine),
		"bad pid":              journalLine(1000000, helperSource+`,"_PID":"01"`, "other"),
		"conflicting service":  journalLine(1000000, nodeSource+`,"UNIT":"shapebox-helper.service"`, revokedLine),
		"manager without unit": journalLine(1000000, `"_PID":"1","_SYSTEMD_UNIT":"init.scope"`, exitLine),
		"manager wrong scope":  journalLine(1000000, strings.Replace(managerSource, "init.scope", "other.service", 1), exitLine),
		"manager revocation":   journalLine(1000000, managerSource, revokedLine),
		"helper revocation":    journalLine(1000000, helperSource, revokedLine),
		"agent exit":           journalLine(1000000, nodeSource, exitLine),
		"helper exit":          journalLine(1000000, strings.Replace(managerSource, "node", "helper", 1), exitLine),
		"wrong exit prefix":    journalLine(1000000, managerSource, strings.Replace(exitLine, "node", "helper", 1)),
	} {
		t.Run(name, func(t *testing.T) {
			got, err := ParseJournal([]byte(raw), 0, journalBoot, time.Second, 2*time.Second)
			if got != (Journal{}) || err != errJournal {
				t.Fatal("unexpected attribution")
			}
		})
	}
}

func TestProcessJournal(t *testing.T) {
	process := NodeSnapshot{Sample: Sample{ExecPID: 321}, StartedAt: 2 * time.Second, ExitedAt: 3 * time.Second}
	const until = 5 * time.Second
	exit := journalLine(3000000, managerSource, exitLine)
	for _, test := range []struct {
		name      string
		from      time.Duration
		revokedAt int
	}{
		{"at start", time.Second, 2000000},
		{"at exit", time.Second, 3000000},
		{"watch already running", 2500 * time.Millisecond, 2600000},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw := journalLine(int(test.from.Microseconds()), nodeSource, "Heartbeat accepted") +
				journalLine(test.revokedAt, nodeSource, revokedLine) + exit +
				journalLine(3500000, nodeSource, "Heartbeat accepted") +
				journalLine(4000000, helperSource, "node agent failed: after exit") +
				journalLine(5000000, managerSource, "shapebox-node.service: Scheduled restart job, restart counter is at 1.")
			got, err := ParseProcessJournal([]byte(raw), 0, journalBoot, test.from, until, process)
			want := Journal{Complete: true, Revoked: 1, Exits: 1, Exit77: 1, Heartbeats: 2, Failures: 1, RestartCounter: 1}
			if err != nil || got != want {
				t.Fatalf("got %+v, %v", got, err)
			}
		})
	}
	valid := journalLine(2500000, nodeSource, revokedLine)
	for name, raw := range map[string]string{
		"missing PID":        journalLine(2500000, `"_SYSTEMD_UNIT":"shapebox-node.service"`, revokedLine) + exit,
		"wrong PID":          strings.Replace(valid, "321", "322", 1) + exit,
		"early revocation":   journalLine(1999999, nodeSource, revokedLine) + exit,
		"late revocation":    valid + exit + journalLine(3000001, nodeSource, revokedLine),
		"early manager exit": valid + journalLine(2999999, managerSource, exitLine),
		"early other status": valid + journalLine(2999999, managerSource, strings.Replace(exitLine, "77/", "1/", 1)),
	} {
		t.Run(name, func(t *testing.T) {
			got, err := ParseProcessJournal([]byte(raw), 0, journalBoot, time.Second, until, process)
			if err != errJournal || got != (Journal{}) {
				t.Fatal("accepted inconsistent process evidence")
			}
		})
	}
	for _, mutate := range []func(*NodeSnapshot){
		func(n *NodeSnapshot) { n.ExecPID = 1 },
		func(n *NodeSnapshot) { n.ExecPID = 1 << 22 },
		func(n *NodeSnapshot) { n.StartedAt = 0 },
		func(n *NodeSnapshot) { n.ExitedAt = n.StartedAt - 1 },
		func(n *NodeSnapshot) { n.ExitedAt = until + 1 },
	} {
		bad := process
		mutate(&bad)
		got, err := ParseProcessJournal([]byte(valid+exit), 0, journalBoot, time.Second, until, bad)
		if err != errJournal || got != (Journal{}) {
			t.Fatal("accepted invalid process interval or PID")
		}
	}
}
