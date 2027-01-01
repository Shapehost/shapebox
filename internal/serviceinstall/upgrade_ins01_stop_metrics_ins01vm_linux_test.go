//go:build linux && integration && ins01vm && ins01cycle && ins01writer && ins01stage && ins01stop

package serviceinstall

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"
)

func checkINS01StopMetrics(t *testing.T, line string, labels ...string) {
	t.Helper()
	fields := strings.Fields(line)
	if len(fields) != len(labels)+2 || fields[0] != "ins01_stop_ms" {
		t.Fatal("unexpected metric count or prefix")
	}
	var last int64
	for i, label := range append(labels, "total") {
		name, value, ok := strings.Cut(fields[i+1], "=")
		ms, err := strconv.ParseInt(value, 10, 64)
		if !ok || name != label || err != nil || ms < last || strconv.FormatInt(ms, 10) != value {
			t.Fatal("unexpected label or nonmonotone offset")
		}
		last = ms
	}
}

func TestINS01StopMetricsRefusal(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if unarmed, report := WithINS01VMStopMetrics(ctx, "off"); unarmed != ctx || report != nil || beginINS01StopMetrics(ctx) != nil {
		t.Fatal("unexpected instrumentation")
	}
	step, report := WithINS01VMStopMetrics(ctx, "elapsed-v1")
	deadline, ok := ctx.Deadline()
	got, bounded := step.Deadline()
	if !ok || !bounded || got != deadline || step.Done() != ctx.Done() || report == nil || report() != "" {
		t.Fatal("modified receipt window or premature metrics")
	}
	// Reject immediately on the empty approval pins. No operator data,
	// service check, watch or owner fixture is needed for this refusal.
	why := CheckINS01VMStopReceipt(step, Plan{}, "unreported", "", "", INS01VMEnrollment{}, INS01VMReceipt{}, "", "")
	if why != "stop-approval" || beginINS01StopMetrics(step) != nil {
		t.Fatal("modified approval outcome or reused timing slot")
	}
	cancel()
	if step.Err() != context.Canceled {
		t.Fatal("detached from caller cancellation")
	}
	checkINS01StopMetrics(t, report())
}

func TestINS01StopMetricsPrefix(t *testing.T) {
	for _, full := range []bool{false, true} {
		ctx, report := WithINS01VMStopMetrics(t.Context(), "elapsed-v1")
		m := beginINS01StopMetrics(ctx)
		if m == nil || report == nil {
			t.Fatal("missing timing slot")
		}
		bound := context.WithValue(ctx, ins01StopBindingKey{}, &ins01StopBinding{metrics: m})
		labels := ins01StopLabels()
		if full {
			for _, label := range labels {
				ins01StopPoint(bound, label)
			}
		} else {
			ins01StopPoint(bound, "install")
			ins01StopPoint(bound, "echo") // missing cycle
			ins01StopPoint(bound, "cycle")
			ins01StopPoint(bound, "unreported")
			ins01StopPoint(bound, "final_recheck")
		}
		if report() != "" {
			t.Fatal("published offsets before return")
		}
		m.finish()
		line := report()
		if full {
			checkINS01StopMetrics(t, line, labels[:]...)
		} else {
			checkINS01StopMetrics(t, line, "install")
		}
		m.enter("cycle")
		if report() != line {
			t.Fatal("changed a returned snapshot")
		}
	}
}
