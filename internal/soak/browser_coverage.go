package soak

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/streamdriver"
)

// BrowserCoverage measures completion cadence, not connection uptime.
type BrowserCoverage struct {
	RunID       string        `json:"run_id"`
	Kind        string        `json:"kind"`
	Completions int           `json:"verified_completions"`
	Longest     time.Duration `json:"longest_gap_ns"`
	From        time.Time     `json:"gap_start"`
	To          time.Time     `json:"gap_end"`
}

func browserCoverage(r recordedRun, start, end time.Time) []BrowserCoverage {
	if r.info.Mix.Stream <= 0 {
		return nil
	}
	byKind := map[string][]time.Time{}
	// Check original worker order before sorting completion times across workers.
	if r.info.CheckStreamActions(r.events, r.streams).Status == "pass" {
		for _, s := range r.streams {
			if s.Time.Before(start) || !s.Time.Before(end) || !s.verifiedTraffic() {
				continue
			}
			k := string(s.Kind)
			byKind[k] = append(byKind[k], s.Time)
		}
	}
	var kinds []string
	if r.info.Stream != nil {
		kinds = r.info.Stream.Kinds
	}
	if len(kinds) == 0 {
		for _, k := range streamdriver.Kinds {
			kinds = append(kinds, string(k))
		}
	}
	rows := make([]BrowserCoverage, 0, len(kinds))
	for _, k := range kinds {
		times := byKind[k]
		slices.SortFunc(times, time.Time.Compare)
		row := BrowserCoverage{RunID: r.info.RunID, Kind: k, Completions: len(times)}
		last := start
		for _, t := range append(times, end) {
			if gap := t.Sub(last); gap > row.Longest {
				row.From, row.To, row.Longest = last, t, gap
			}
			last = t
		}
		rows = append(rows, row)
	}
	return rows
}

// RequireBrowserCoverage applies a caller-selected bound independently of
// the metrics scrape interval. A run with streams disabled contributes no rows.
func (r *Report) RequireBrowserCoverage(gap time.Duration) {
	c := Check{Name: "browser_coverage", Status: "fail", Limit: "verified completions for every configured run and kind, maximum gap " + gap.String()}
	if r.Observation == nil || len(r.Observation.Browser) == 0 || gap <= 0 {
		c.Detail = "missing browser coverage or invalid gap"
		r.Checks = append(r.Checks, c)
		r.Pass = false
		return
	}
	for _, row := range r.Observation.Browser {
		c.Target = row.RunID + "/" + row.Kind
		c.Status = statusOf(row.Completions > 0 && row.Longest <= gap)
		c.Final = row.Longest.Seconds()
		c.Detail = fmt.Sprintf("%d verified completions, longest gap %s", row.Completions, row.Longest)
		r.Checks = append(r.Checks, c)
		r.Pass = r.Pass && c.Status == "pass"
	}
}

func browserCoverageMarkdown(b *strings.Builder, rows []BrowserCoverage) {
	if len(rows) == 0 {
		return
	}
	b.WriteString("\n## Verified browser completions in the shared window\n\n| Run | Kind | Completions | Longest gap | From | To |\n| --- | --- | --- | --- | --- | --- |\n")
	for _, row := range rows {
		fmt.Fprintf(b, "| %s | %s | %d | %s | %s | %s |\n", row.RunID, row.Kind, row.Completions, row.Longest, row.From.Format(time.RFC3339Nano), row.To.Format(time.RFC3339Nano))
	}
}
