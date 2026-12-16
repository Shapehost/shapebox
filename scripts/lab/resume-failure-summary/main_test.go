package main

import (
	"bytes"
	"io"
	"log/slog"
	"strings"
	"testing"
)

var args = []string{"ordinary", strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 64)}

const prefix = "2026/12/14 17:44:00 "

var ordinary = prefix + `{"version":1,"event":"checkpoint_resume_failure","checkpoint_id":"` + args[1] + `","operation_id":"` + args[2] + `","command_sha256":"` + args[3] + `","stage":"backend_start","class":"recovery_required","errno":5,"errno_name":"EIO","message":"private detail"}` + "\n"
var transition = strings.NewReplacer(`"checkpoint_resume_failure"`, `"checkpoint_transition_resume_failure","phase":"prepare"`, "backend_start", "transition_provenance").Replace(ordinary)

func TestProjection(t *testing.T) {
	for _, tc := range []struct{ kind, in, want string }{
		{"ordinary", ordinary, `{"scope":"helper_resume_diagnostics","kind":"ordinary","events":[{"helper_local_time":"2026/12/14 17:44:00","stage":"backend_start","class":"recovery_required","errno":5}]}`},
		{"transition", transition + strings.NewReplacer("prepare", "launch", "transition_provenance", "guest_ready").Replace(transition), `{"scope":"helper_resume_diagnostics","kind":"transition","events":[{"helper_local_time":"2026/12/14 17:44:00","phase":"prepare","stage":"transition_provenance","class":"recovery_required","errno":5},{"helper_local_time":"2026/12/14 17:44:00","phase":"launch","stage":"guest_ready","class":"recovery_required","errno":5}]}`},
	} {
		var out bytes.Buffer
		if !collect(append([]string{tc.kind}, args[1:]...), strings.NewReader(tc.in), &out) || out.String() != tc.want+"\n" {
			t.Errorf("%s unexpected summary", tc.kind)
		}
	}
}

func TestRefusalIsAtomic(t *testing.T) {
	change := func(old, new string) string { return strings.Replace(ordinary, old, new, 1) }
	for name, line := range map[string]string{
		"blank": "\n", "truncated": strings.TrimSuffix(ordinary, "\n"), "mixed": transition,
		"timestamp": change("17:44", "25:44"), "prefix": change(prefix, ""),
		"checkpoint": change(args[1], args[2]), "operation": change(args[2], args[1]), "digest": change(args[3], strings.Repeat("d", 64)),
		"version": change(`"version":1`, `"version":2`), "alias": change("stage", "Stage"),
		"duplicate": change(`"class":`, `"class":"busy","class":`), "unknown": change(`"class":`, `"other":true,"class":`),
		"transition only": change("backend_start", "transition_provenance"), "suspend": change("recovery_required", "intent_retained"),
		"invalid cause": change("backend_start", "private"), "too long": strings.Repeat("a", maxLine+1) + "\n",
	} {
		var out bytes.Buffer
		if collect(args, strings.NewReader(ordinary+line), &out) || out.Len() != 0 {
			t.Errorf("%s: emitted invalid batch", name)
		}
	}
}

func TestBoundedInput(t *testing.T) {
	if !collect(args, strings.NewReader(strings.Repeat(ordinary, maxEvents)), io.Discard) {
		t.Fatal("full batch refused")
	}
	for _, input := range []string{"", strings.Repeat(ordinary, maxEvents+1), strings.Repeat("x", maxEvents*(maxLine+1)+1)} {
		if collect(args, strings.NewReader(input), io.Discard) {
			t.Fatal("invalid batch accepted")
		}
	}
	for _, phase := range []string{"", "resume"} {
		if collect(append([]string{"transition"}, args[1:]...), strings.NewReader(strings.Replace(transition, "prepare", phase, 1)), io.Discard) {
			t.Fatal("bad phase accepted")
		}
	}
	if collect(args, io.MultiReader(strings.NewReader(ordinary), broken{}), io.Discard) || collect(args, strings.NewReader(ordinary), broken{}) {
		t.Fatal("ignored I/O error")
	}
}

type broken struct{}

func (broken) Read([]byte) (int, error)  { return 0, io.ErrUnexpectedEOF }
func (broken) Write([]byte) (int, error) { return 0, io.ErrShortWrite }

func TestConfiguredLogFormats(t *testing.T) {
	for _, format := range []string{"json", "text"} {
		t.Run(format, func(t *testing.T) {
			var buf bytes.Buffer
			var h slog.Handler = slog.NewTextHandler(&buf, nil)
			if format == "json" {
				h = slog.NewJSONHandler(&buf, nil)
			}
			logger := slog.New(h)
			for _, component := range []string{"helper", "node"} {
				buf.Reset()
				logger.With("component", component).Info(strings.TrimSuffix(strings.TrimPrefix(ordinary, prefix), "\n"))
				var out bytes.Buffer
				if ok := collect(args, &buf, &out); ok != (component == "helper") || strings.Contains(out.String(), "private") {
					t.Fatalf("%s: wrong projection", component)
				}
			}
		})
	}
}

func TestDenyTableProjection(t *testing.T) {
	for _, probe := range []string{"deny-probe-table", "deny-probe-cleanup"} {
		line := strings.NewReplacer("backend_start", "network_probe", `"errno":`, `"probe":"`+probe+`","errno":`).Replace(ordinary)
		want := `{"scope":"helper_resume_diagnostics","kind":"ordinary","events":[{"helper_local_time":"2026/12/14 17:44:00","stage":"network_probe","class":"recovery_required","probe":"` + probe + `","errno":5}]}` + "\n"
		var out bytes.Buffer
		if !collect(args, strings.NewReader(line), &out) || out.String() != want {
			t.Errorf("unexpected summary for %s", probe)
		}
		for _, invalid := range []string{strings.Replace(line, "network_probe", "network_rebind", 1), strings.Replace(line, probe, probe+"-extra", 1)} {
			out.Reset()
			if collect(args, strings.NewReader(line+invalid), &out) || out.Len() != 0 {
				t.Errorf("accepted invalid batch for %s", probe)
			}
		}
	}
}
