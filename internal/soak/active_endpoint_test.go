package soak

import "testing"

func TestSimultaneousLeakEndpoints(t *testing.T) {
	for _, key := range []string{
		`shapebox_operations{status="pending",type="create"}`,
		`shapebox_operations{status="running",type="delete"}`,
		`shapebox_sessions_active{kind="terminal"}`,
		`shapebox_http_streams_active{kind="desktop"}`,
		"shapebox_node_helper_cgroup_pids",
	} {
		for _, phase := range []string{PhaseBaseline, PhaseFinal} {
			t.Run(key+"/"+phase, func(t *testing.T) {
				a, _ := overlapping()
				a.finalReserved = a.baselineReserved
				if key == helperPIDs {
					a.sampleValues = func(m map[string]float64) { m[helperPIDs] = 0 }
				}
				b := a
				b.id = "B"
				peer := writeRun(t, b)
				for _, v := range []float64{0, 1, -1, 0.5} {
					dir := writeRun(t, a)
					editSamples(t, dir, func(rows []Sample) []Sample {
						for i := range rows {
							if rows[i].Phase == phase {
								rows[i].Values[key] = v
							}
						}
						return rows
					})
					for _, dirs := range [][]string{{peer, dir}, {dir, peer}} {
						rep, err := Combine(dirs)
						if err != nil {
							t.Fatal(err)
						}
						if rep.Pass != (v == 0) || v != 0 && check(rep, "leak_checks") == nil {
							t.Fatalf("count %g: %s", v, Markdown(rep))
						}
					}
				}
			})
		}
	}
}
