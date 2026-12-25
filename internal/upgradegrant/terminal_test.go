package upgradegrant

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParseTerminal(t *testing.T) {
	p := Pending{Authorization: strings.Repeat("a", 64), Plan: strings.Repeat("b", 64)}
	r := Terminal{Authorization: p.Authorization, Plan: p.Plan, Receipt: strings.Repeat("c", 64), Outcome: "completed"}
	pair := `"authorization_sha256":"` + p.Authorization + `","plan_sha256":"` + p.Plan + `"`
	receipt := `"receipt_sha256":"` + r.Receipt + `"`
	outcome := `"outcome":"completed"`
	body := "{" + pair + "," + receipt + "," + outcome + "}"
	raw, err := json.Marshal(r)
	if err != nil || string(raw) != body || r.Pending() != p {
		t.Fatal("terminal wire format or pending pins changed", err)
	}
	for _, valid := range []string{body, "{ " + outcome + ",\n" + receipt + "," + pair + " }", body + strings.Repeat(" ", (16<<10)-len(body))} {
		if got, ok := ParseTerminal([]byte(valid)); !ok || got != r {
			t.Fatal("valid terminal marker refused")
		}
		if _, ok := ParsePending([]byte(valid)); ok {
			t.Fatal("terminal marker accepted for startup")
		}
	}
	for name, bad := range map[string]string{
		"empty":             "",
		"null":              "null",
		"pending":           "{" + pair + "}",
		"no_receipt":        "{" + pair + "," + outcome + "}",
		"no_outcome":        "{" + pair + "," + receipt + "}",
		"null_member":       strings.Replace(body, receipt, `"receipt_sha256":null`, 1),
		"wrong_type":        strings.Replace(body, outcome, `"outcome":true`, 1),
		"unknown":           `{"extra":null,` + body[1:],
		"duplicate":         "{" + receipt + "," + body[1:],
		"escaped_duplicate": `{"outc\u006fme":"completed",` + body[1:],
		"alias":             strings.Replace(body, "outcome", "Outcome", 1),
		"authorization":     strings.Replace(body, p.Authorization, strings.ToUpper(p.Authorization), 1),
		"plan":              strings.Replace(body, p.Plan, p.Plan[1:], 1),
		"receipt":           strings.Replace(body, r.Receipt, strings.Repeat("g", 64), 1),
		"rollback":          strings.Replace(body, "completed", "rolled_back", 1),
		"unverified":        strings.Replace(body, "completed", "node_unverified", 1),
		"rollback_failed":   strings.Replace(body, "completed", "rollback_failed", 1),
		"trailing":          body + "{}",
		"oversize":          body + strings.Repeat(" ", (16<<10)+1-len(body)),
	} {
		t.Run(name, func(t *testing.T) {
			if got, ok := ParseTerminal([]byte(bad)); ok || got != (Terminal{}) {
				t.Fatal("invalid marker produced terminal evidence")
			}
		})
	}
}
