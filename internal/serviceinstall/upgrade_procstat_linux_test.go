package serviceinstall

import (
	"strconv"
	"strings"
	"testing"
)

func TestUpgradeHelperStart(t *testing.T) {
	const pid = 731
	const uid = "Uid:\t0\t0\t0\t0\n"
	const gid = "Gid:\t61002\t61002\t61002\t61002\n"
	const status = "Name:\tnode-agent\n" + uid + gid + "Groups:\t61002\n"
	// Fields 4 through 21 include signed counters. Distinct neighbours
	// around the start tick make an off-by-one read visible.
	stat := func(comm, state, ticks string) string {
		return "731 (" + comm + ") " + state + " 1 2 3 0 -1" + strings.Repeat(" 0", 12) + " 19 " + ticks + " 768 64\n"
	}
	good := stat("node-agent", "S", "9876543210")
	for _, state := range []string{"R", "S", "D"} {
		for _, comm := range []string{"node-agent", "a) Z 0 (b)", "line\n) S ("} {
			got, err := upgradeHelperStart(pid, []byte(stat(comm, state, "9876543210")), []byte(status))
			if err != nil || got != 9876543210 {
				t.Fatalf("comm=%q state=%s: got %d, %v", comm, state, got, err)
			}
		}
	}
	reject := func(name string, process int, raw, ids string) {
		t.Helper()
		if got, err := upgradeHelperStart(process, []byte(raw), []byte(ids)); got != 0 || err != ErrRecoveryRequired {
			t.Errorf("%s: got %d, %v", name, got, err)
		}
	}
	for _, other := range []int{-1, 0, 1, pid + 1} {
		reject("wrong pid", other, good, status)
	}
	for _, raw := range []string{"", "0" + good, "+" + good, strings.Replace(good, "(", "[", 1),
		strings.Replace(good, ")", "]", 1), "731 (short) R 1 2 3\n",
		strings.Replace(good, " 19 ", "  ", 1), strings.Replace(good, " 19 ", " junk ", 1),
		stat("x\x00y", "S", "8"), stat(strings.Repeat("x", 4096), "S", "8")} {
		reject("malformed stat", pid, raw, status)
	}
	for _, state := range []string{"", "SS", "Z", "X", "T", "t", "I", "?"} {
		reject("state "+state, pid, stat("helper", state, "12"), status)
	}
	for _, ticks := range []string{"", "0", "-1", "+1", "01", "1.5", "18446744073709551616"} {
		reject("ticks "+ticks, pid, stat("helper", "S", ticks), status)
	}
	for _, ids := range []string{"", uid, gid, status + uid, gid + status, status + "Uid:0 0 0 0\n", uid + "Gid: 61002\n",
		"Uid: 0 0 0 0 0\n" + gid, status + "\x00", status + strings.Repeat("x", 65536)} {
		reject("malformed status", pid, good, ids)
	}
	for i := 1; i <= 4; i++ {
		for _, line := range []string{uid, gid} {
			fields := strings.Fields(line)
			fields[i] = "1"
			reject(fields[0]+strconv.Itoa(i), pid, good, strings.Replace(status, line, strings.Join(fields, "\t")+"\n", 1))
		}
	}
}
