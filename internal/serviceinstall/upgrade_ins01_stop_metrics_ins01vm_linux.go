//go:build linux && integration && ins01vm && ins01cycle && ins01writer && ins01stage && ins01stop

package serviceinstall

import (
	"context"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Offsets mark entry, never completion. A truncated prefix still accounts
// for time until the synchronous check returned, including its cleanup.
const ins01StopPointCount = 21

func ins01StopLabels() [ins01StopPointCount]string {
	return [ins01StopPointCount]string{
		"install", "cycle", "echo", "target_input", "source", "intent", "stage",
		"admission", "controls", "handoff", "dispatch", "post_exit", "adopt",
		"closed_clock", "owner_pin", "post_publish", "inspect", "locked_review",
		"recheck", "snapshot", "final_recheck",
	}
}

type ins01StopMetricsKey struct{}

type ins01StopSink struct {
	used   atomic.Bool
	result atomic.Pointer[ins01StopOffsets]
}

type ins01StopOffsets struct {
	ms    [ins01StopPointCount]int64
	n     int
	total int64
}

// WithINS01VMStopMetrics arms one local timing report. The command fixture
// reads it during test cleanup. No authorization or launch inputs enter it.
func WithINS01VMStopMetrics(ctx context.Context, mode string) (context.Context, func() string) {
	if ctx == nil || mode != "elapsed-v1" || ctx.Value(ins01StopMetricsKey{}) != nil {
		return ctx, nil
	}
	sink := new(ins01StopSink)
	return context.WithValue(ctx, ins01StopMetricsKey{}, sink), func() string {
		s := sink.result.Load()
		if s == nil {
			return ""
		}
		var b strings.Builder
		b.WriteString("ins01_stop_ms")
		for i, label := range ins01StopLabels() {
			if i == s.n {
				break
			}
			b.WriteByte(' ')
			b.WriteString(label)
			b.WriteByte('=')
			b.WriteString(strconv.FormatInt(s.ms[i], 10))
		}
		b.WriteString(" total=")
		b.WriteString(strconv.FormatInt(s.total, 10))
		return b.String()
	}
}

// Only the synchronous receipt owner writes offsets. Never measure in a
// monitor, service callback, cancellation handler or protected predicate.
type ins01StopTimer struct {
	start  time.Time
	sink   *ins01StopSink
	points ins01StopOffsets
	cut    bool
}

func beginINS01StopMetrics(ctx context.Context) *ins01StopTimer {
	if ctx == nil {
		return nil
	}
	sink, _ := ctx.Value(ins01StopMetricsKey{}).(*ins01StopSink)
	if sink == nil || !sink.used.CompareAndSwap(false, true) {
		return nil
	}
	return &ins01StopTimer{start: time.Now(), sink: sink}
}

func (m *ins01StopTimer) enter(label string) {
	if m == nil || m.cut {
		return
	}
	i := m.points.n
	if i >= ins01StopPointCount || label != ins01StopLabels()[i] {
		// Drop an unexpected suffix without affecting the operation.
		m.cut = true
		return
	}
	m.points.ms[i] = time.Since(m.start).Milliseconds()
	m.points.n++
}

func (m *ins01StopTimer) finish() {
	result := m.points
	result.total = time.Since(m.start).Milliseconds()
	m.cut = true
	m.sink.result.Store(&result)
}

func ins01StopPoint(ctx context.Context, label string) {
	if ctx != nil {
		if x, _ := reviewedINS01Stop(ctx).(*ins01StopBinding); x != nil {
			x.metrics.enter(label)
		}
	}
}
