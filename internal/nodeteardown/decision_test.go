package nodeteardown

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestTeardownDecision(t *testing.T) {
	host := Host{Hostname: "failed", MachineIDHash: FileSHA256([]byte("machine"))}
	plan := FileSHA256([]byte("plan"))
	enrolled := Decision{
		Version: DecisionVersion, Kind: DecisionKind, Use: UseLabDrill,
		Hostname: host.Hostname, MachineIDHash: host.MachineIDHash, InstallPlanDigest: plan,
		Enrollment: EnrollmentEnrolled, NodeID: "node", WorkloadTeardown: WorkloadTeardownCompleted,
		Reason: "failed install", DecidedBy: "operator", Reference: "review",
	}
	cancelled := enrolled
	cancelled.Enrollment, cancelled.NodeID, cancelled.WorkloadTeardown = EnrollmentNeverEnrolled, "", ""
	cancelled.TicketID, cancelled.ReservedNodeID, cancelled.TicketCancellation = "ticket", "reserved", TicketCancelledWithdrawn
	encode := func(d Decision) string {
		t.Helper()
		raw, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	loss := enrolled
	loss.WorkloadTeardown = WorkloadTeardownAcceptedLoss
	for name, d := range map[string]Decision{"completed": enrolled, "cancelled": cancelled, "loss": loss} {
		t.Run(name, func(t *testing.T) {
			raw := strings.Replace(encode(d), `{"version":1,`, "{\n ", 1)
			raw = strings.TrimSuffix(raw, "}") + `, "version" : 1 }` + "\n"
			if got, err := DecodeDecision([]byte(raw)); err != nil || got != d {
				t.Fatal("refused reordered decision", err)
			}
		})
	}
	invalid := func(t *testing.T, raw string) {
		t.Helper()
		var reason *Refusal
		if got, err := DecodeDecision([]byte(raw)); !errors.As(err, &reason) || reason.Reason != RefusalInvalidDecision || got != (Decision{}) {
			t.Fatal("expected invalid decision", err)
		}
	}
	for name, field := range map[string]string{
		"duplicate_use":      `"use":"production"`,
		"duplicate_workload": `"workload_teardown":"loss_accepted"`,
		"escaped_duplicate":  `"\u0075se":"lab_drill"`,
		"case_alias":         `"Use":"lab_drill"`,
		"optional_null":      `"ticket_id":null`,
		"extra":              `"confirmation":true`,
	} {
		t.Run(name, func(t *testing.T) { invalid(t, "{"+field+","+encode(enrolled)[1:]) })
	}
	t.Run("case_only", func(t *testing.T) {
		invalid(t, strings.Replace(encode(cancelled), `"ticket_id"`, `"Ticket_ID"`, 1))
	})
	t.Run("duplicate_ticket", func(t *testing.T) {
		invalid(t, `{"ticket_cancellation":"pending",`+encode(cancelled)[1:])
	})
	for name, edit := range map[string]func(*Decision){
		"version":              func(d *Decision) { d.Version++ },
		"kind":                 func(d *Decision) { d.Kind = "" },
		"reference":            func(d *Decision) { d.Reference = "" },
		"workload":             func(d *Decision) { d.WorkloadTeardown = "" },
		"mixed":                func(d *Decision) { d.TicketID = "ticket" },
		"missing_cancellation": func(d *Decision) { *d = cancelled; d.TicketCancellation = "" },
	} {
		t.Run(name, func(t *testing.T) {
			d := enrolled
			edit(&d)
			raw := encode(d)
			invalid(t, raw)
			cp := CP{Enrollment: d.Enrollment, NodeID: d.NodeID, Binding: BindingUnbound}
			got, err := bindDecision(cp, host, plan, &d, FileSHA256([]byte(raw)))
			var reason *Refusal
			if !errors.As(err, &reason) || reason.Reason != RefusalInvalidDecision || got != cp {
				t.Fatal("bound invalid direct decision", err)
			}
		})
	}
}
