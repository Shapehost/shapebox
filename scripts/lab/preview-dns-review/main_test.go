package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

const (
	v4    = "192.0.2.1"
	v6    = "2001:db8::1"
	owner = "*.preview.example.net"
)

func sample() (expected, inventory) {
	return expected{"https://console.example.com", "https://preview.example.net:9443", []string{v4, v6}},
		inventory{[]record{{owner, "AAAA", v6}, {owner, "A", v4}}}
}

func line(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw) + "\n"
}

func pin(raw string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(raw)))
}

func TestComparison(t *testing.T) {
	for _, mode := range []string{"dual", "v4", "v6", "private suffix"} {
		t.Run(mode, func(t *testing.T) {
			want, got := sample()
			a, aaaa := 1, 1
			switch mode {
			case "v4":
				want.Addresses = want.Addresses[:1]
				got.Records = got.Records[1:]
				aaaa = 0
			case "v6":
				want.Addresses = want.Addresses[1:]
				got.Records = got.Records[:1]
				a = 0
			case "private suffix":
				want.Base = "https://github.io"
				for i := range got.Records {
					got.Records[i].Name = "*.github.io"
				}
			}
			first, second := line(t, want), line(t, got)
			args := []string{pin(first), pin(second)}
			var out, stderr bytes.Buffer
			if run(args, strings.NewReader(first+second), &out, &stderr) != 0 || stderr.Len() != 0 {
				t.Fatal("refused matching inventory")
			}
			expectedOutput := fmt.Sprintf(`{"scope":"offline_preview_dns_comparison","expected_sha256":"%s","inventory_sha256":"%s","a":%d,"aaaa":%d,"base_is_public_suffix":%t,"admission":false}`+"\n",
				args[0], args[1], a, aaaa, mode == "private suffix")
			if out.String() != expectedOutput {
				t.Fatalf("unexpected report %q", out.String())
			}
		})
	}
}

func refuse(t *testing.T, args []string, raw string) {
	t.Helper()
	var out, stderr bytes.Buffer
	if run(args, strings.NewReader(raw), &out, &stderr) == 0 || out.Len() != 0 || stderr.String() != "offline preview DNS comparison refused\n" {
		t.Fatal("expected redacted refusal")
	}
}

func TestRepinnedContradictions(t *testing.T) {
	for name, mutate := range map[string]func(*expected, *inventory){
		"shared site": func(e *expected, _ *inventory) { e.Dashboard = "https://console.example.net" },
		"nested under private suffix": func(e *expected, i *inventory) {
			e.Dashboard, e.Base = "https://console.github.io", "https://github.io"
			for j := range i.Records {
				i.Records[j].Name = "*.github.io"
			}
		},
		"ICANN suffix": func(e *expected, i *inventory) {
			e.Base = "https://co.uk"
			for j := range i.Records {
				i.Records[j].Name = "*.co.uk"
			}
		},
		"empty":             func(e *expected, i *inventory) { e.Addresses = nil; i.Records = nil },
		"duplicate address": func(e *expected, _ *inventory) { e.Addresses[1] = v4 },
		"duplicate row":     func(_ *expected, i *inventory) { i.Records[0] = i.Records[1] },
		"missing":           func(_ *expected, i *inventory) { i.Records = i.Records[:1] },
		"additional":        func(_ *expected, i *inventory) { i.Records = append(i.Records, record{owner, "A", "192.0.2.2"}) },
		"retired":           func(_ *expected, i *inventory) { i.Records[1].Value = "192.0.2.2" },
		"other label":       func(_ *expected, i *inventory) { i.Records[0].Name = "dev.preview.example.net" },
		"apex":              func(_ *expected, i *inventory) { i.Records[0].Name = "preview.example.net" },
		"trailing dot":      func(_ *expected, i *inventory) { i.Records[0].Name += "." },
		"alias":             func(_ *expected, i *inventory) { i.Records[0].Type = "CNAME" },
		"delegation":        func(_ *expected, i *inventory) { i.Records[0].Type = "NS" },
		"wrong family":      func(_ *expected, i *inventory) { i.Records[0].Type = "A" },
		"missing fields":    func(_ *expected, i *inventory) { i.Records[0] = record{Name: owner} },
	} {
		t.Run(name, func(t *testing.T) {
			e, i := sample()
			mutate(&e, &i)
			first, second := line(t, e), line(t, i)
			refuse(t, []string{pin(first), pin(second)}, first+second)
		})
	}
}

func TestInvalidGatewayAddress(t *testing.T) {
	for _, value := range []string{"", "192.0.2.01", "gateway.example.net", "192.0.2.1:443", "127.0.0.1", "10.0.0.1", "169.254.1.1", "224.0.0.1", "0.0.0.0", "::", "::1", "fc00::1", "::ffff:192.0.2.1", "2001:db8::1%eth0", "2001:0db8::1"} {
		t.Run(value, func(t *testing.T) {
			e, i := sample()
			family := "A"
			if strings.Contains(value, ":") {
				family = "AAAA"
			}
			e.Addresses = []string{value}
			i.Records = []record{{owner, family, value}}
			first, second := line(t, e), line(t, i)
			refuse(t, []string{pin(first), pin(second)}, first+second)
		})
	}
}

func TestExactBytesAndPins(t *testing.T) {
	e, i := sample()
	first, second := line(t, e), line(t, i)
	for _, args := range [][]string{nil, {pin(first)}, {pin(second), pin(first)}, {pin(first), pin(second), "extra"}, {pin(first + " "), pin(second)}, {pin(first), pin(second + " ")}} {
		refuse(t, args, first+second)
	}
	for _, bad := range []string{
		strings.Replace(second, `"type":"A"`, `"type":"CNAME","type":"A"`, 1),
		strings.Replace(second, `"name"`, `"Name"`, 1),
		strings.Replace(second, `"name"`, `"extra":"private","name"`, 1),
		second + "\n", second + second, strings.TrimSuffix(second, "\n"), second + strings.Repeat(" ", maxInput),
	} {
		refuse(t, []string{pin(first), pin(bad)}, first+bad)
	}
}

func TestCustomerComparison(t *testing.T) {
	_, got := sample()
	second := line(t, got)
	for _, shared := range []string{"", "https://shared.example.org"} {
		first := `{"dashboard":"https://example.com","base":"https://preview.example.net","addresses":["192.0.2.1","2001:db8::1"],"shared":"` + shared + `"}` + "\n"
		args := []string{"--customer", pin(first), pin(second)}
		var out, stderr bytes.Buffer
		if run(args, strings.NewReader(first+second), &out, &stderr) != 0 || stderr.Len() != 0 {
			t.Fatal("refused customer comparison")
		}
		want := fmt.Sprintf(`{"scope":"offline_customer_preview_dns_comparison","expected_sha256":"%s","inventory_sha256":"%s","a":1,"aaaa":1,"base_is_public_suffix":false,"admission":false}`+"\n", args[1], args[2])
		if out.String() != want {
			t.Fatalf("unexpected customer report %q", out.String())
		}
		// Dropping the mode or changing either file without repinning must fail.
		refuse(t, args[1:], first+second)
		refuse(t, args, strings.Replace(first, `"shared":"`+shared+`"`, `"shared":"https://elsewhere.example.edu"`, 1)+second)
		refuse(t, args, first+line(t, inventory{[]record{got.Records[1], got.Records[0]}}))
		wrong := strings.Replace(second, owner, "*.elsewhere.example.net", 1)
		refuse(t, []string{"--customer", pin(first), pin(wrong)}, first+wrong)
	}
}

func TestCustomerComparisonRejectsProofTXT(t *testing.T) {
	e, i := sample()
	first := line(t, customerExpected{expected: e})
	second := line(t, i)
	if _, ok := review([]string{"--customer", pin(first), pin(second)}, strings.NewReader(first+second)); !ok {
		t.Fatal("expected the wildcard records alone to pass")
	}
	i.Records = append(i.Records, record{"_shapebox-preview.preview.example.net", "TXT", "shapebox-preview-v1=" + strings.Repeat("a", 64)})
	second = line(t, i)
	refuse(t, []string{"--customer", pin(first), pin(second)}, first+second)
}

func TestCustomerComparisonRefusals(t *testing.T) {
	for _, tc := range []struct{ name, dashboard, base, shared string }{
		{"apex", "example.com", "example.net", ""},
		{"private suffix apex", "example.com", "github.io", ""},
		{"same registration", "a.github.io", "b.github.io", ""},
		{"shared customer registration", "example.com", "preview.example.net", "https://shared.example.net:9443"},
		{"shared dashboard registration", "example.com", "preview.example.net", "https://shared.example.com"},
		{"invalid shared", "example.com", "preview.example.net", "https://private@shared.example.org"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := customerExpected{expected{"https://" + tc.dashboard, "https://" + tc.base, []string{v4}}, tc.shared}
			got := inventory{[]record{{"*." + tc.base, "A", v4}}}
			first, second := line(t, want), line(t, got)
			refuse(t, []string{"--customer", pin(first), pin(second)}, first+second)
		})
	}
	e, i := sample()
	legacy, second := line(t, e), line(t, i)
	for _, first := range []string{
		legacy,
		strings.Replace(legacy, "}", `,"shared":null}`, 1),
		strings.Replace(legacy, "}", `,"shared":"https://shared.example.net","shared":""}`, 1),
	} {
		refuse(t, []string{"--customer", pin(first), pin(second)}, first+second)
	}
}
