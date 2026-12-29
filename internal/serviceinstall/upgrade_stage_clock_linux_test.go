package serviceinstall

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestUpgradeStageClock(t *testing.T) {
	for _, name := range []string{"fresh", "confirmed", "changed", "stale", "future", "zero", "zone", "error", "lost", "canceled", "missing"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			floor := time.Now().UTC().Add(-time.Minute)
			stage := "staged"
			if name == "confirmed" || name == "changed" {
				stage = "intent"
			}
			calls, checks := 0, 0
			stable := func(context.Context) error {
				checks++
				if name == "lost" && checks == 2 {
					return ErrRecoveryRequired
				}
				return nil
			}
			var sampled time.Time
			clock := func(_ context.Context, s string) (time.Time, error) {
				if checks != 1 || s != stage {
					t.Fatal("unprotected request")
				}
				calls++
				sampled = time.Now().UTC()
				switch name {
				case "confirmed", "stale":
					sampled = floor
				case "changed":
					sampled = floor.Add(time.Second)
				case "future":
					sampled = sampled.Add(time.Hour)
				case "zero":
					sampled = time.Time{}
				case "zone":
					sampled = sampled.In(time.FixedZone("other", 0))
				case "error":
					return sampled, ErrRecoveryRequired
				case "canceled":
					cancel()
				}
				return sampled, nil
			}
			if name == "missing" {
				clock = nil
			}
			got, err := sampleStageTime(ctx, clock, stage, floor, stable)
			if name == "fresh" || name == "confirmed" {
				if err != nil || got != sampled || calls != 1 || checks != 2 {
					t.Fatal("lost supervised instant", got, err)
				}
			} else if err != ErrRecoveryRequired || !got.IsZero() || name != "missing" && calls != 1 {
				t.Fatal("uncertain stage time", got, err)
			}
		})
	}
}

func stageCodecFixture() (stagePacket, time.Time) {
	limit := time.Now().UTC().Truncate(time.Second).Add(time.Minute + 123456789*time.Nanosecond)
	return stagePacket{
		Version: 1, Plan: hash([]byte("reviewed")), Boot: "c723c433-c3ea-4b13-96a1-6ba45ac2cc12",
		Attempt: "0123456789abcdef0123456789abcdef", Sequence: 2, Operation: "plan",
		Until: limit.Format(time.RFC3339Nano),
	}, limit
}

func TestUpgradeStagePacket(t *testing.T) {
	operations := append([]string{"begin", "plan"}, upgradegrant.CompletedStages()[:7]...)
	operations = append(operations, "candidate", "helper_started", "rollback_intent", "boundary", "release", "forward")
	for i, op := range operations {
		t.Run(op, func(t *testing.T) {
			p, limit := stageCodecFixture()
			p.Operation, p.Sequence = op, uint64(i+1)
			attempt := p.Attempt
			value := "2026-12-26T22:17:12.123456789Z"
			switch op {
			case "begin":
				attempt, value = "", hash([]byte("source"))
			case "forward":
				p.Sequence, value = 12, "ok"
			case "release":
				p.From, value = 42, "ok"
			case "candidate", "boundary":
				value = "18446744073709551615"
			}
			got, until, err := parseStageRequest(upgradeJSON(t, p), p.Plan, p.Boot, attempt, p.Sequence, limit)
			if err != nil || got != p || until != limit {
				t.Fatal("lost request binding", got, until, err)
			}
			reply := p
			reply.Value = value
			if actual, err := p.response(upgradeJSON(t, reply)); err != nil || actual != value {
				t.Fatal("lost reply binding", actual, err)
			}
		})
	}
}

func TestUpgradeStageRequestRefusal(t *testing.T) {
	for _, name := range []string{
		"empty", "oversize", "whitespace", "duplicate", "unknown", "version", "plan", "boot", "attempt",
		"bad_plan", "bad_boot", "zero_attempt", "upper_attempt", "short_attempt", "missing_attempt",
		"sequence_zero", "sequence_high", "replay", "early_plan", "late_begin", "verified", "operation",
		"candidate_early", "candidate_late", "candidate_from", "candidate_skipped", "last_non_release",
		"missing_from", "extra_from", "expired", "over_limit", "zone", "fraction", "value",
	} {
		t.Run(name, func(t *testing.T) {
			p, limit := stageCodecFixture()
			plan, boot, attempt, seq := p.Plan, p.Boot, p.Attempt, p.Sequence
			switch name {
			case "version":
				p.Version++
			case "plan":
				plan = hash(nil)
			case "boot":
				boot = "a" + boot[1:]
			case "attempt":
				attempt = "a" + attempt[1:]
			case "bad_plan":
				p.Plan, plan = "invalid", "invalid"
			case "bad_boot":
				p.Boot, boot = "invalid", "invalid"
			case "zero_attempt", "upper_attempt", "short_attempt":
				p.Sequence, seq, p.Operation, attempt = 1, 1, "begin", ""
				switch name {
				case "zero_attempt":
					p.Attempt = strings.Repeat("0", 32)
				case "upper_attempt":
					p.Attempt = strings.ToUpper(p.Attempt)
				case "short_attempt":
					p.Attempt = p.Attempt[1:]
				}
			case "missing_attempt":
				attempt = ""
			case "sequence_zero":
				p.Sequence, seq = 0, 0
			case "sequence_high":
				p.Sequence, seq, p.Operation, p.From = 15, 15, "release", 42
			case "candidate_early":
				p.Sequence, seq, p.Operation = 9, 9, "candidate"
			case "candidate_late":
				p.Sequence, seq, p.Operation = 11, 11, "candidate"
			case "candidate_from":
				p.Sequence, seq, p.Operation, p.From = 10, 10, "candidate", 42
			case "candidate_skipped":
				p.Sequence, seq, p.Operation = 10, 10, "helper_started"
			case "last_non_release":
				p.Sequence, seq, p.Operation = 14, 14, "boundary"
			case "replay":
				seq++
			case "early_plan":
				p.Sequence, seq, attempt = 1, 1, ""
			case "late_begin":
				p.Operation = "begin"
			case "verified":
				p.Operation = "helper_verified"
			case "operation":
				p.Operation = "retry"
			case "missing_from":
				p.Sequence, seq, p.Operation = 11, 11, "release"
			case "extra_from":
				p.From = 1
			case "expired":
				p.Until = limit.Add(-time.Hour).Format(time.RFC3339Nano)
			case "over_limit":
				p.Until = limit.Add(time.Nanosecond).Format(time.RFC3339Nano)
			case "zone":
				p.Until = strings.TrimSuffix(p.Until, "Z") + "+00:00"
			case "fraction":
				p.Until = limit.Truncate(time.Second).Format("2006-01-02T15:04:05.000Z")
			case "value":
				p.Value = "ok"
			}
			raw := upgradeJSON(t, p)
			switch name {
			case "empty":
				raw = nil
			case "oversize":
				raw = append(raw, strings.Repeat(" ", 513-len(raw))...)
			case "whitespace":
				raw = append(raw, '\n')
			case "duplicate":
				first, _, _ := strings.Cut(string(raw), ",")
				raw = append([]byte(first+","), raw[1:]...)
			case "unknown":
				raw = append([]byte("{\"other\":1,"), raw[1:]...)
			}
			got, until, err := parseStageRequest(raw, plan, boot, attempt, seq, limit)
			if err != ErrRecoveryRequired || got != (stagePacket{}) || !until.IsZero() {
				t.Fatal("accepted uncertain request", got, until, err)
			}
		})
	}
}

func TestUpgradeStageResponseRefusal(t *testing.T) {
	for _, name := range []string{
		"empty", "oversize", "whitespace", "version", "plan", "boot", "attempt", "sequence", "operation", "from", "until",
		"missing", "zero_time", "zone", "fraction", "instant_ok", "begin", "forward", "release",
		"zero", "signed", "leading_zero", "overflow", "boundary_ok",
	} {
		t.Run(name, func(t *testing.T) {
			p, limit := stageCodecFixture()
			q := p
			q.Value = "2026-12-26T22:17:12Z"
			switch name {
			case "version":
				q.Version++
			case "plan":
				q.Plan = hash(nil)
			case "boot":
				q.Boot = "a" + q.Boot[1:]
			case "attempt":
				q.Attempt = "a" + q.Attempt[1:]
			case "sequence":
				q.Sequence++
			case "operation":
				q.Operation = "intent"
			case "from":
				p.Operation, q.Operation, p.From, q.From, q.Value = "release", "release", 41, 42, "ok"
			case "until":
				q.Until = limit.Add(-time.Second).Format(time.RFC3339Nano)
			case "missing":
				q.Value = ""
			case "zero_time":
				q.Value = time.Time{}.Format(time.RFC3339Nano)
			case "zone":
				q.Value = "2026-12-26T22:17:12+00:00"
			case "fraction":
				q.Value = "2026-12-26T22:17:12.100Z"
			case "instant_ok":
				q.Value = "ok"
			case "begin", "forward", "release":
				p.Operation, q.Operation = name, name
				if name == "begin" {
					p.Sequence, q.Sequence = 1, 1
				}
				if name == "release" {
					p.From, q.From = 42, 42
				}
			case "zero", "signed", "leading_zero", "overflow", "boundary_ok":
				p.Operation, q.Operation = "boundary", "boundary"
				q.Value = map[string]string{
					"zero": "0", "signed": "+1", "leading_zero": "01",
					"overflow": "18446744073709551616", "boundary_ok": "ok",
				}[name]
			}
			raw := upgradeJSON(t, q)
			switch name {
			case "empty":
				raw = nil
			case "oversize":
				raw = append(raw, strings.Repeat(" ", 513-len(raw))...)
			case "whitespace":
				raw = append(raw, '\n')
			}
			if got, err := p.response(raw); got != "" || err != ErrRecoveryRequired {
				t.Fatal("accepted uncertain reply", got, err)
			}
		})
	}
}
