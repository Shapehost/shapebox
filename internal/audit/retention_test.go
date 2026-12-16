package audit

import (
	"bytes"
	"crypto/sha256"
	"math"
	"testing"
	"time"
)

func TestValidRetentionTime(t *testing.T) {
	last := time.UnixMicro(math.MaxInt64)
	for _, at := range []time.Time{time.UnixMicro(0), time.UnixMicro(-1), last} {
		if !validRetentionTime(at) {
			t.Fatalf("refused exact time %v", at)
		}
	}
	for _, at := range []time.Time{{}, time.Unix(1, 1), last.Add(time.Microsecond)} {
		if validRetentionTime(at) {
			t.Fatalf("accepted invalid time %v", at)
		}
	}
}

func TestEventRetentionBoundary(t *testing.T) {
	now := time.Date(2025, 3, 1, 1, 2, 3, 4000, time.UTC)
	cutoff := time.Date(2024, 1, 26, 1, 2, 3, 4000, time.UTC)
	if !now.Add(-eventRetention).Equal(cutoff) {
		t.Fatal("expected 400 elapsed days across leap year")
	}
	report := RetentionReport{CheckedAt: now, Cutoff: cutoff}
	for _, at := range []time.Time{cutoff.Add(time.Microsecond), now, cutoff.In(time.FixedZone("local", 8*3600)), now.Add(time.Microsecond), cutoff.Add(-time.Microsecond)} {
		report.observe(at)
	}
	if report.Events != 5 || report.Expired != 2 || report.Future != 1 || report.ExpiredPrefix != 0 || report.BlockedExpired != 2 {
		t.Fatal(report)
	}
}

func TestRetentionPrefixStopsAtFirstNewerEvent(t *testing.T) {
	now := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	cutoff := now.Add(-eventRetention)
	for _, newer := range []time.Time{cutoff.Add(time.Microsecond), now.Add(time.Microsecond)} {
		r := RetentionReport{CheckedAt: now, Cutoff: cutoff}
		r.observe(cutoff)
		r.observe(cutoff.Add(-time.Hour))
		if r.ExpiredPrefix != 2 || r.BlockedExpired != 0 {
			t.Fatal(r)
		}
		r.observe(newer)
		r.observe(cutoff)
		r.observe(now)
		r.observe(cutoff.Add(-time.Hour))
		if r.Events != 6 || r.Expired != 4 || r.ExpiredPrefix != 2 || r.BlockedExpired != 2 {
			t.Fatal(r)
		}
	}
}

func TestRetentionScanKeepsOnlyExpiredPrefixDigest(t *testing.T) {
	now := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	cutoff := now.Add(-eventRetention)
	newScan := func() retentionScan {
		return retentionScan{RetentionReport: RetentionReport{CheckedAt: now, Cutoff: cutoff}}
	}
	digest := bytes.Repeat([]byte{1}, sha256.Size)
	s := newScan()
	s.add(Row{OccurredAt: cutoff, RowHash: digest})
	digest[0] = 2
	s.add(Row{OccurredAt: now, RowHash: digest})
	s.add(Row{OccurredAt: cutoff.Add(-time.Hour), RowHash: digest})
	if !bytes.Equal(s.prefixHash[:], bytes.Repeat([]byte{1}, sha256.Size)) || s.ExpiredPrefix != 1 || s.BlockedExpired != 1 {
		t.Fatal("prefix digest changed after buffer reuse or a blocked event")
	}
	s = newScan()
	s.add(Row{OccurredAt: now, RowHash: digest})
	s.add(Row{OccurredAt: cutoff, RowHash: digest})
	if s.prefixHash != [sha256.Size]byte{} || s.ExpiredPrefix != 0 || s.BlockedExpired != 1 {
		t.Fatal("blocked expiry created a boundary")
	}
}

func TestRetentionWarningWindow(t *testing.T) {
	for _, d := range []time.Duration{-time.Hour, 0, time.Nanosecond, time.Microsecond + 1, eventRetention + time.Microsecond} {
		if result, err := ReviewRetentionWarning(t.Context(), nil, d); err == nil || result != (RetentionWarning{}) {
			t.Fatalf("invalid window accepted %v", d)
		}
	}
	now := time.Date(2025, 3, 1, 1, 2, 3, 4000, time.UTC)
	cutoff := now.Add(-eventRetention)
	for _, tc := range []struct {
		window time.Duration
		due    int64
	}{{time.Microsecond, 1}, {24 * time.Hour, 2}, {eventRetention, 4}} {
		s := retentionScan{RetentionReport: RetentionReport{CheckedAt: now, Cutoff: cutoff}, warningWindow: tc.window}
		for _, at := range []time.Time{cutoff, now, now.Add(time.Microsecond), cutoff.Add(24 * time.Hour), cutoff.Add(time.Microsecond), cutoff.Add(24*time.Hour + time.Microsecond), cutoff.Add(-time.Hour)} {
			s.add(Row{OccurredAt: at})
		}
		if s.dueSoon != tc.due || s.Expired != 2 || s.Future != 1 || s.ExpiredPrefix != 1 || s.BlockedExpired != 1 {
			t.Fatalf("window %v: due %d report %+v", tc.window, s.dueSoon, s.RetentionReport)
		}
	}
}
