package upgradegrant

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
)

func TestParsePending(t *testing.T) {
	p := Pending{Authorization: strings.Repeat("a", 64), Plan: strings.Repeat("b", 64)}
	auth := `"authorization_sha256":"` + p.Authorization + `"`
	plan := `"plan_sha256":"` + p.Plan + `"`
	body := "{" + auth + "," + plan + "}"
	for _, raw := range []string{body, "{ " + plan + ",\n" + auth + " }", body + strings.Repeat(" ", (16<<10)-len(body))} {
		if got, ok := ParsePending([]byte(raw)); !ok || got != p {
			t.Fatal("valid pending marker refused")
		}
	}
	for name, raw := range map[string]string{
		"empty":             "",
		"null":              "null",
		"missing":           "{" + auth + "}",
		"null_member":       "{" + auth + `,"plan_sha256":null}`,
		"wrong_type":        "{" + auth + `,"plan_sha256":1}`,
		"unknown":           "{" + auth + "," + plan + `,"extra":null}`,
		"terminal":          "{" + auth + "," + plan + `,"receipt_sha256":"` + p.Plan + `","outcome":"completed"}`,
		"duplicate":         "{" + auth + "," + plan + "," + plan + "}",
		"escaped_duplicate": "{" + auth + "," + plan + "," + strings.Replace(plan, "plan", `pl\u0061n`, 1) + "}",
		"alias":             strings.Replace(body, "plan_sha256", "Plan_SHA256", 1),
		"uppercase":         strings.Replace(body, p.Authorization, strings.ToUpper(p.Authorization), 1),
		"short":             strings.Replace(body, p.Plan, p.Plan[1:], 1),
		"trailing":          body + "{}",
		"oversize":          body + strings.Repeat(" ", (16<<10)+1-len(body)),
	} {
		t.Run(name, func(t *testing.T) {
			if got, ok := ParsePending([]byte(raw)); ok || got != (Pending{}) {
				t.Fatal("invalid marker produced pending evidence")
			}
		})
	}
}

func TestParseHeartbeatAck(t *testing.T) {
	a := HeartbeatAck{
		Version: 1, Node: strings.Repeat("1", 32), Invocation: strings.Repeat("a", 32),
		Generation: strings.Repeat("b", 64), Sequence: math.MaxInt64,
		Pending: Pending{Authorization: strings.Repeat("c", 64), Plan: strings.Repeat("d", 64)},
	}
	want := `{"version":1,"node_id":"` + a.Node + `","invocation_id":"` + a.Invocation +
		`","generation_sha256":"` + a.Generation + `","sequence":9223372036854775807,"service_upgrade":{"authorization_sha256":"` +
		a.Pending.Authorization + `","plan_sha256":"` + a.Pending.Plan + `"}}`
	raw, err := json.Marshal(a)
	if err != nil || string(raw) != want {
		t.Fatal("acknowledgement wire format changed", err)
	}
	if got, ok := ParseHeartbeatAck(raw); !ok || got != a {
		t.Fatal("valid acknowledgement refused")
	}
	refuse := func(t *testing.T, raw []byte) {
		t.Helper()
		if got, ok := ParseHeartbeatAck(raw); ok || got != (HeartbeatAck{}) {
			t.Fatal("invalid acknowledgement produced evidence")
		}
	}
	for name, mutate := range map[string]func(*HeartbeatAck){
		"version":       func(v *HeartbeatAck) { v.Version++ },
		"node":          func(v *HeartbeatAck) { v.Node = v.Node[1:] },
		"nonhex":        func(v *HeartbeatAck) { v.Node = strings.Repeat("g", 32) },
		"invocation":    func(v *HeartbeatAck) { v.Invocation = strings.Repeat("0", 32) },
		"uppercase":     func(v *HeartbeatAck) { v.Invocation = strings.ToUpper(v.Invocation) },
		"generation":    func(v *HeartbeatAck) { v.Generation += "0" },
		"zero":          func(v *HeartbeatAck) { v.Sequence = 0 },
		"negative":      func(v *HeartbeatAck) { v.Sequence = -1 },
		"authorization": func(v *HeartbeatAck) { v.Pending.Authorization = "" },
		"plan":          func(v *HeartbeatAck) { v.Pending.Plan = strings.ToUpper(v.Pending.Plan) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := a
			mutate(&bad)
			if bad.Valid() {
				t.Fatal("accepted invalid fields")
			}
			raw, err := json.Marshal(bad)
			if err != nil {
				t.Fatal(err)
			}
			refuse(t, raw)
		})
	}
	for name, bad := range map[string]string{
		"lf":        want + "\n",
		"space":     " " + want,
		"duplicate": `{"version":1,` + want[1:],
		"unknown":   `{"extra":true,` + want[1:],
		"alias":     strings.Replace(want, "node_id", "NODE_ID", 1),
		"escaped":   strings.Replace(want, "node_id", `nod\u0065_id`, 1),
		"reordered": strings.Replace(want, `"version":1,"node_id":"`+a.Node+`"`, `"node_id":"`+a.Node+`","version":1`, 1),
		"overflow":  strings.Replace(want, "9223372036854775807", "9223372036854775808", 1),
		"oversize":  want + strings.Repeat(" ", 16<<10),
	} {
		t.Run(name, func(t *testing.T) { refuse(t, []byte(bad)) })
	}
}
