package upgradegrant

import (
	"strings"
	"testing"
)

func TestParseTerminalCapabilities(t *testing.T) {
	want := Terminal{
		Authorization: strings.Repeat("a", 64),
		Plan:          strings.Repeat("b", 64),
		Receipt:       strings.Repeat("c", 64),
		Outcome:       "completed",
	}
	generation := strings.Repeat("d", 64)
	body := `{ "outcome": "compl\u0065ted", "receipt_sha256":"` + want.Receipt + `",
		"plan_sha256":"` + want.Plan + `","authorization_sha256":"` + want.Authorization + `" }`
	host := `"host_generation_sha256":"` + generation + `"`
	service := `"service_upgrade": ` + body
	caps := `{` + host + `,` + service + ` , "other":{"nested":true}}`
	for _, valid := range []string{caps, caps + strings.Repeat(" ", (16<<10)-len(caps))} {
		raw := []byte(valid)
		got, gen, exact, ok := ParseTerminalCapabilities(raw)
		clear(raw)
		if !ok || got != want || gen != generation || string(exact) != body {
			t.Fatal("lost report, generation or original value")
		}
	}
	for name, bad := range map[string]string{
		"empty":                "",
		"null":                 "null",
		"array":                "[" + caps + "]",
		"trailing":             caps + "{}",
		"oversize":             caps + strings.Repeat(" ", (16<<10)+1-len(caps)),
		"missing_generation":   "{" + service + "}",
		"missing_report":       "{" + host + "}",
		"invalid_generation":   strings.Replace(caps, generation, strings.ToUpper(generation), 1),
		"generation_type":      strings.Replace(caps, host, `"host_generation_sha256":true`, 1),
		"generation_alias":     `{"HostGeneration-SHA256":null,` + caps[1:],
		"report_alias":         `{"service-Upgrade":null,` + caps[1:],
		"duplicate_generation": "{" + host + "," + caps[1:],
		"duplicate_report":     `{"service_\u0075pgrade":null,` + caps[1:],
		"duplicate_member":     strings.Replace(caps, body, `{"outcome":null,`+body[1:], 1),
		"duplicate_unrelated":  strings.Replace(caps, `"nested":true`, `"nested":null,"nested":true`, 1),
		"invalid_utf8":         strings.Replace(caps, "nested", "\xff", 1),
		"pending":              strings.Replace(caps, body, `{"authorization_sha256":"`+want.Authorization+`","plan_sha256":"`+want.Plan+`"}`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			got, gen, exact, ok := ParseTerminalCapabilities([]byte(bad))
			if ok || got != (Terminal{}) || gen != "" || exact != nil {
				t.Fatal("invalid capabilities produced terminal evidence")
			}
		})
	}
}
