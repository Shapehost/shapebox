package m1review

import (
	"strings"
	"testing"
	"time"
)

const nodeShow = `MainPID=0
Result=success
NRestarts=0
ExecMainStartTimestampMonotonic=153000000
ExecMainExitTimestampMonotonic=163000000
ExecMainPID=104
ExecMainCode=1
ExecMainStatus=77
Id=shapebox-node.service
LoadState=loaded
ActiveState=inactive
SubState=dead
`

func TestNodeShowReview(t *testing.T) {
	a, p, o := fixture(t, "/var/lib/shapebox")
	n, err := ParseNodeShow(nodeShow, 0, 163*time.Second)
	if err != nil || n.Sample != o.Start.Sample || n.Code != o.Start.Code || n.Status != o.Start.Status ||
		n.Result != o.Start.Result || n.StartedAt != o.StartedAt || n.ExitedAt != o.ExitedAt {
		t.Fatal(n, err)
	}
	collected := strings.NewReplacer("=153000000", "=0", "=163000000", "=0", "=104", "=0", "Code=1", "Code=0", "Status=77", "Status=0").Replace(nodeShow)
	s, err := ParseNodeShow(collected, 0, o.Start.Settle[0].At)
	if err != nil || !s.down(n.ExecPID) || s.ExecPID != 0 {
		t.Fatal(s, err)
	}
	o.Start.Settle[0] = s.Sample
	if err := Review(a, p, o); err != nil {
		t.Fatal(err)
	}
	o.Start.Sample = s.Sample
	if Review(a, p, o) == nil {
		t.Fatal("used collected state as a captured exit")
	}
	failed := strings.NewReplacer("inactive", "failed", "dead", "failed", "success", "exit-code").Replace(nodeShow)
	s, err = ParseNodeShow(failed, 0, o.Before.At+20*time.Second)
	if err != nil || !s.down(n.ExecPID) {
		t.Fatal(s, err)
	}
	restarted, err := ParseNodeShow(strings.Replace(nodeShow, "NRestarts=0", "NRestarts=1", 1), 0, 164*time.Second)
	if err != nil || restarted.Restarts != 1 || restarted.down(n.ExecPID) {
		t.Fatal(restarted, err)
	}
}

func TestNodeShowReject(t *testing.T) {
	at := 164 * time.Second
	reject := func(raw string, rc int, when time.Duration) {
		t.Helper()
		s, err := ParseNodeShow(raw, rc, when)
		if err == nil || s != (NodeSnapshot{Sample: Sample{At: when}}) {
			t.Fatalf("accepted or retained invalid observation %+v for %q", s, raw)
		}
	}
	reject(nodeShow, 1, at)
	reject(nodeShow, 0, 0)
	reject(nodeShow, 0, 162*time.Second)
	reject(nodeShow[:len(nodeShow)-1], 0, at)
	reject(nodeShow+"\n", 0, at)
	reject(nodeShow+strings.Repeat("x", 1024)+"\n", 0, at)
	reject(nodeShow+"Other=1\n", 0, at)
	for line := range strings.SplitSeq(strings.TrimSuffix(nodeShow, "\n"), "\n") {
		reject(strings.Replace(nodeShow, line+"\n", "", 1), 0, at)
		reject(nodeShow+line+"\n", 0, at)
		reject(strings.Replace(nodeShow, line, "Unknown=0", 1), 0, at)
	}
	for from, values := range map[string][]string{
		"inactive":        {"active", "activating", "unknown"},
		"dead":            {"auto-restart", "failed", "<unprintable>"},
		"success":         {"", "timeout", "something"},
		"loaded":          {"not-found"},
		"MainPID=0":       {"MainPID=1", "MainPID=104", "MainPID=-1"},
		"ExecMainPID=104": {"ExecMainPID=0", "ExecMainPID=4194304", "ExecMainPID=2147483648"},
		"ExecMainCode=1":  {"ExecMainCode=0", "ExecMainCode=4"},
		"Status=77":       {"Status=256", "Status=+77", "Status= 77"},
		"NRestarts=0":     {"NRestarts=4294967296", "NRestarts=00", "NRestarts=0\r"},
		"153000000":       {"0", "163000001", "18446744073709551615", "18446744073709551616"},
		"163000000":       {"0"},
	} {
		for _, v := range values {
			reject(strings.Replace(nodeShow, from, v, 1), 0, at)
		}
	}
	reject(strings.NewReplacer("inactive", "failed", "dead", "failed", "success", "start-limit-hit").Replace(nodeShow), 0, at)
}

func TestHelperShow(t *testing.T) {
	at := 164 * time.Second
	running := strings.NewReplacer("MainPID=0", "MainPID=104", "inactive", "active", "dead", "running",
		"Code=1", "Code=0", "Status=77", "Status=0", "163000000", "0").Replace(nodeShow)
	raw := strings.Replace(running, "shapebox-node", "shapebox-helper", 1)
	if !HelperRunning(raw, 0, at) || HelperRunning(raw, 1, at) || HelperRunning(running, 0, at) ||
		HelperRunning(strings.Replace(raw, "MainPID=104", "MainPID=105", 1), 0, at) ||
		HelperRunning(strings.Replace(nodeShow, "shapebox-node", "shapebox-helper", 1), 0, at) {
		t.Fatal("incorrect helper classification")
	}
	if s, err := ParseNodeShow(raw, 0, at); err == nil || s.Complete {
		t.Fatal("helper substituted for node")
	}
	if s, err := ParseNodeShow(running, 0, at); err != nil || s.down(104) {
		t.Fatal("running node classified as stopped", s, err)
	}
}

func TestSignalStatusInSettlement(t *testing.T) {
	// ExecMainStatus is a signal number for CLD_KILLED and CLD_DUMPED.
	// An impossible value would otherwise be lost when retaining Sample.
	for code, result := range map[string]string{"2": "signal", "3": "core-dump"} {
		raw := strings.NewReplacer("inactive", "failed", "dead", "failed", "success", result, "Code=1", "Code="+code).Replace(nodeShow)
		for _, status := range []string{"0", "65", "77", "255"} {
			s, err := ParseNodeShow(strings.Replace(raw, "Status=77", "Status="+status, 1), 0, 164*time.Second)
			if err == nil || s.down(104) {
				t.Fatalf("accepted impossible signal %s with code %s", status, code)
			}
		}
		s, err := ParseNodeShow(strings.Replace(raw, "Status=77", "Status=11", 1), 0, 164*time.Second)
		if err != nil || !s.down(104) {
			t.Fatal(s, err)
		}
	}
}
