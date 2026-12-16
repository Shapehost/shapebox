package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/scripts/lab/m1review"
)

const bootFixture = "afed1234-1111-2222-3333-444444444444"

func stableBoot() string { return bootFixture + "\n" }

func sample(pid int, start, exit time.Duration) string {
	active, sub, main, code, status := "inactive", "dead", 0, 0, 0
	if exit > 0 {
		code, status = 1, 77
	} else if pid != 0 {
		active, sub, main = "active", "running", pid
	}
	return fmt.Sprintf(`Id=shapebox-node.service
LoadState=loaded
ActiveState=%s
SubState=%s
Result=success
MainPID=%d
ExecMainPID=%d
ExecMainCode=%d
ExecMainStatus=%d
NRestarts=0
ExecMainStartTimestampMonotonic=%d
ExecMainExitTimestampMonotonic=%d
`, active, sub, main, pid, code, status, start.Microseconds(), exit.Microseconds())
}

func TestReadOnlyCommand(t *testing.T) {
	cmd := showCommand(context.Background())
	want := []string{"/usr/bin/systemctl", "show", "--all", "--no-pager", "--property=" + m1review.ShowProperties, "shapebox-node.service"}
	if cmd.Path != want[0] || !slices.Equal(cmd.Args, want) || !slices.Equal(cmd.Env, []string{"LC_ALL=C", "PATH=/usr/bin:/bin"}) {
		t.Fatal("unexpected systemctl command")
	}
	for _, args := range [][]string{nil, {"watch", "20"}, {"start"}, {"start", "1"}, {"start", "02"}, {"start", "+2"}, {"start", "4194304"}, {"restart", "17"}} {
		if run(args, io.Discard, stableBoot, func() m1review.ShowRead { t.Fatal("attempted read"); return m1review.ShowRead{} }, nil) {
			t.Fatal("invalid arguments accepted")
		}
	}
}

func simulate(t *testing.T, args []string, period time.Duration, want bool, event func(int, *m1review.ShowRead)) []m1review.ShowRead {
	t.Helper()
	var buf bytes.Buffer
	n := 0
	read := func() m1review.ShowRead {
		r := m1review.ShowRead{At: time.Minute + time.Duration(n)*period}
		event(n, &r)
		n++
		return r
	}
	ok := run(args, &buf, stableBoot, read, func(d time.Duration) {
		if d != 250*time.Millisecond && !(args[0] == "watch" && d == 200*time.Millisecond) {
			t.Fatal("unexpected sleep")
		}
	})
	var stream m1review.PollStream
	if json.Unmarshal(buf.Bytes(), &stream) != nil || stream.BootID != bootFixture {
		t.Fatal("missing boot binding")
	}
	out := stream.Reads
	if ok != want || len(out) != n || strings.Contains(buf.String(), "private") {
		t.Fatalf("verdict %v, retained %d of %d", ok, len(out), n)
	}
	return out
}

func TestExitAndSettlement(t *testing.T) {
	for _, mode := range []string{"watch", "start", "start collected", "start immediate"} {
		t.Run(mode, func(t *testing.T) {
			args := []string{"start", "22"}
			start := time.Minute + 300*time.Millisecond
			if mode == "watch" {
				args = []string{"watch"}
				start = time.Second
			}
			reads := simulate(t, args, interval, true, func(i int, r *m1review.ShowRead) {
				switch {
				case mode != "watch" && i < 2:
					r.Raw = sample(22, time.Second, 2*time.Second)
					if mode == "start collected" {
						r.Raw = sample(0, 0, 0)
					}
				case i < 3 && mode != "start immediate":
					r.Raw = sample(44, start, 0)
				case i < 5:
					r.Raw = sample(44, start, time.Minute+480*time.Millisecond)
					if mode != "start immediate" {
						r.Raw = sample(44, start, time.Minute+600*time.Millisecond)
					}
				default:
					r.Raw = sample(0, 0, 0)
				}
			})
			count := 124
			if mode == "start immediate" {
				count--
			}
			if len(reads) != count || reads[count-1].At-reads[count-121].At != 30*time.Second {
				t.Fatal("incomplete settlement")
			}
		})
	}
}

func TestFailedReadsRetained(t *testing.T) {
	for _, fault := range []string{"failed first", "malformed", "failed last", "restarted", "clock", "late watch", "wrong prior"} {
		t.Run(fault, func(t *testing.T) {
			args := []string{"watch"}
			if fault == "wrong prior" {
				args = []string{"start", "99"}
			}
			reads := simulate(t, args, interval, false, func(i int, r *m1review.ShowRead) {
				r.Raw = sample(22, time.Second, time.Minute+100*time.Millisecond)
				if i == 0 {
					r.Raw = sample(22, time.Second, 0)
					switch fault {
					case "failed first":
						r.Raw, r.RC = "private", -1
					case "late watch", "wrong prior":
						r.Raw = sample(22, time.Second, time.Minute)
					}
				}
				if i == 60 {
					switch fault {
					case "malformed":
						r.Raw += "private"
					case "restarted":
						r.Raw = sample(55, time.Minute+time.Second, 0)
					case "clock":
						r.At = 0
					}
				}
				if i == 121 && fault == "failed last" {
					r.Raw, r.RC = "private", 3
				}
			})
			last := reads[len(reads)-1]
			switch fault {
			case "failed first", "late watch", "wrong prior":
				if len(reads) != 1 {
					t.Fatal("invalid baseline")
				}
			case "clock":
				if last.At != 0 || last.Raw != "" {
					t.Fatal("invalid clock evidence")
				}
			case "malformed":
				if reads[60].Raw != "" || reads[60].RC != 0 || len(reads) != 122 {
					t.Fatal("malformed evidence")
				}
			case "failed last":
				if last.RC != 3 || last.Raw != "" || len(reads) != 122 {
					t.Fatal("final read lost")
				}
			}
		})
	}
}

func TestBudgets(t *testing.T) {
	for _, tc := range []struct {
		args   []string
		period time.Duration
		count  int
	}{
		{[]string{"watch"}, watchInterval, 3001},
		{[]string{"start", "22"}, interval, 361},
		{[]string{"watch"}, time.Millisecond, 4000},
	} {
		reads := simulate(t, tc.args, tc.period, false, func(i int, r *m1review.ShowRead) {
			r.Raw = sample(22, time.Second, 0)
			if tc.args[0] == "start" {
				r.Raw = sample(0, 0, 0)
			}
		})
		if len(reads) != tc.count {
			t.Fatal("wrong budget", len(reads))
		}
	}
}

func TestBootBinding(t *testing.T) {
	for _, bad := range []string{"", bootFixture, stableBoot() + "\n", strings.ToUpper(stableBoot()), "00000000-0000-0000-0000-000000000000\n", "private\n"} {
		if run([]string{"watch"}, io.Discard, func() string { return bad }, func() m1review.ShowRead { t.Fatal("read after invalid boot"); return m1review.ShowRead{} }, nil) {
			t.Fatal("invalid boot accepted")
		}
	}
	for _, after := range []string{"private\n", "afed1234-1111-2222-3333-444444444445\n"} {
		var buf bytes.Buffer
		calls := 0
		boot := func() string {
			calls++
			if calls == 1 {
				return stableBoot()
			}
			return after
		}
		n := 0
		read := func() m1review.ShowRead {
			exit := time.Duration(0)
			if n > 0 {
				exit = time.Minute + time.Millisecond
			}
			r := m1review.ShowRead{At: time.Minute + time.Duration(n)*interval, Raw: sample(77, time.Second, exit)}
			n++
			return r
		}
		if run([]string{"watch"}, &buf, boot, read, func(time.Duration) {}) {
			t.Fatal("accepted boot change")
		}
		var stream m1review.PollStream
		if calls != 2 || json.Unmarshal(buf.Bytes(), &stream) != nil || stream.BootID != "" || len(stream.Reads) != 122 || strings.Contains(buf.String(), "private") {
			t.Fatal("unbound evidence not preserved correctly")
		}
	}
}

// Advance the clock by both the requested sleeps and the time spent in
// systemctl. An exit just after a completed poll leaves almost no slack.
func TestWatchReadLatency(t *testing.T) {
	for _, tc := range []struct {
		name     string
		readTime time.Duration
		want     bool
	}{
		{"normal", 15 * time.Millisecond, true},
		{"exact limit", 51 * time.Millisecond, true},
		{"one microsecond late", 51*time.Millisecond + time.Microsecond, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Minute
			exit := now + time.Millisecond
			read := func() m1review.ShowRead {
				if now < exit {
					return m1review.ShowRead{At: now, Raw: sample(22, time.Second, 0)}
				}
				now += tc.readTime
				return m1review.ShowRead{At: now, Raw: sample(22, time.Second, exit)}
			}
			reads, ok := poll(true, 0, read, func(d time.Duration) { now += d })
			if ok != tc.want {
				t.Fatalf("exit observed after %s, verdict %v", reads[1].At-exit, ok)
			}
		})
	}
}

func TestFullWatchAndSettlement(t *testing.T) {
	now := time.Minute
	limit := now + 600*time.Second
	read := func() m1review.ShowRead {
		exit := time.Duration(0)
		if now >= limit {
			exit = limit
		}
		return m1review.ShowRead{At: now, Raw: sample(22, time.Second, exit)}
	}
	reads, ok := poll(true, 0, read, func(d time.Duration) {
		want := 200 * time.Millisecond
		if now >= limit {
			want = 250 * time.Millisecond
		}
		if d != want {
			t.Fatalf("sleep %s at %s, expected %s", d, now, want)
		}
		now += d
	})
	// Baseline plus 3,000 watch intervals and 120 settlement intervals.
	if !ok || len(reads) != 3121 || reads[3000].At != limit || now != limit+30*time.Second {
		t.Fatalf("watch completed %v with %d reads at %s", ok, len(reads), now)
	}
}
