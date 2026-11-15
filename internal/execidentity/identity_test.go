package execidentity

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestAdmissionReplayAndClockFloor(t *testing.T) {
	now := time.Unix(1800000000, 0)
	key := fmt.Sprintf("exec-v2-%010d-%s", now.Unix(), strings.Repeat("a", 32))
	n, e := Parse(key)
	if e != nil || n != now.Unix() {
		t.Fatal(n, e)
	}
	if !ValidAt(n, 0, now, true) || ValidAt(n, 0, now.Add(AdmissionWindow), true) || !ValidAt(n, 0, now.Add(AdmissionWindow), false) {
		t.Fatal("admission/replay boundaries")
	}
	floor := Floor(now.Add(RetentionWindow), 0)
	if ValidAt(n, floor, now, false) || Floor(now, floor) != floor {
		t.Fatal("clock rollback resurrects identity")
	}
	for _, s := range []string{"exec-v2-bad", "exec-v2-0000000000-" + strings.Repeat("a", 32)} {
		if _, e = Parse(s); e == nil {
			t.Fatal(s)
		}
	}
	if n, e = Parse("legacy"); n != 0 || e != nil {
		t.Fatal("legacy changed")
	}
}
