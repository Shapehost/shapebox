package soak

import "testing"

func TestGuestSessionEvidence(t *testing.T) {
	a, b := overlapping()
	a.finalReserved = 1
	a.sessions, b.sessions = 2, 2
	create := Event{Time: at(3), Phase: PhaseSteady, Action: "create", Machine: "m00001", Worker: 1, Outcome: "success"}
	session := Event{Time: at(7), Phase: PhaseSteady, Action: "session", Machine: "m00001", Worker: -2, Outcome: "success", Seconds: 1}
	b.events = []Event{session}
	peer := writeRun(t, b)
	for name, change := range map[string]func(*Event){
		"missing":           nil,
		"exec":              func(e *Event) { e.Action = "exec" },
		"wrong_worker":      func(e *Event) { e.Worker = 1 },
		"drain_worker":      func(e *Event) { e.Worker = 0 },
		"unconfigured":      func(e *Event) { e.Worker = -3 },
		"failed":            func(e *Event) { e.Outcome, e.Error = "failure", "exec" },
		"wrong_machine":     func(e *Event) { e.Machine = "m00000" },
		"wrong_step":        func(e *Event) { e.Step = "create" },
		"operation":         func(e *Event) { e.Operation = "op" },
		"pressure_window":   func(e *Event) { e.ClientWindow = &ClientWindow{} },
		"negative_duration": func(e *Event) { e.Seconds = -1 },
		"peer_only_time":    func(e *Event) { e.Time = at(11) },
		"valid":             func(*Event) {},
	} {
		t.Run(name, func(t *testing.T) {
			a.events = []Event{create}
			if change != nil {
				e := session
				change(&e)
				a.events = append(a.events, e)
			}
			dir := writeRun(t, a)
			single, err := BuildReport(dir)
			if name == "negative_duration" {
				if _, combinedErr := Combine([]string{peer, dir}); err == nil || combinedErr == nil {
					t.Fatal("accepted negative duration")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			both, err := Combine([]string{peer, dir})
			if err != nil {
				t.Fatal(err)
			}
			for _, rep := range []Report{single, both} {
				ok := name == "valid"
				found := false
				for _, c := range rep.Checks {
					if c.Name == "run_guest_sessions" && c.Target == a.id {
						found = true
						if c.Status != statusOf(ok) || (c.Final == 1) != ok {
							t.Errorf("unexpected guest session verdict %+v", c)
						}
					}
				}
				if !found || rep.Pass != ok {
					t.Fatalf("missing or incorrect per-run evidence: %s", Markdown(rep))
				}
			}
		})
	}
}
