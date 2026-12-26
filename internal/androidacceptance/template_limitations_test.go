package androidacceptance

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/androidruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

type alteredLimitationsAPI struct {
	fakeAPI
	change func(*androidruntime.Limitations)
}

func (a alteredLimitationsAPI) Templates(ctx context.Context) ([]machines.Template, error) {
	list, err := a.fakeAPI.Templates(ctx)
	if err == nil {
		a.change(&list[0].Android.Limitations)
	}
	return list, err
}

func TestTemplateLimitationsBeforeAdmission(t *testing.T) {
	for name, change := range map[string]func(*androidruntime.Limitations){
		"promotion":           func(l *androidruntime.Limitations) { l.RuntimeAcceptance = "qualified" },
		"missing_label":       func(l *androidruntime.Limitations) { l.RuntimeAcceptance = "" },
		"play_store":          func(l *androidruntime.Limitations) { l.PlayStore = true },
		"play_integrity":      func(l *androidruntime.Limitations) { l.PlayIntegrity = true },
		"network":             func(l *androidruntime.Limitations) { l.GuestNetwork = "bridged" },
		"missing_abi_refusal": func(l *androidruntime.Limitations) { l.PreinstallABIRefusal = "" },
		"missing_disclosures": func(l *androidruntime.Limitations) { l.Statements = nil },
		"missing_viewer_limit": func(l *androidruntime.Limitations) {
			l.Statements = slices.DeleteFunc(l.Statements, func(s string) bool { return strings.Contains(s, "RFB viewer") })
		},
		"unknown_version": func(l *androidruntime.Limitations) { l.Version++ },
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld()
			d := driver(w, 1)
			d.Identity = map[string]string{"runtime_acceptance_label": "qualified"}
			d.API = alteredLimitationsAPI{fakeAPI{w}, change}
			r := d.Run(t.Context())
			if r.Passed || !failedIDs(r)["M6-05.limitations"] || w.hits["create"] != 0 {
				t.Fatalf("passed=%t failures=%v create calls=%d", r.Passed, r.Failures, w.hits["create"])
			}
			if _, ok := r.Identity["runtime_acceptance_label"]; ok {
				t.Fatal("recorded an unverified acceptance label")
			}
		})
	}
}

func TestAcceptanceLabelFromTemplateOnly(t *testing.T) {
	d := driver(newWorld(), 1)
	d.Identity = map[string]string{"runtime_acceptance_label": "qualified", "build": "fixture"}
	r := d.Run(t.Context())
	if !r.Passed || r.Identity["runtime_acceptance_label"] != androidruntime.TemplateLimitations().RuntimeAcceptance || r.Identity["build"] != "fixture" {
		t.Fatalf("identity=%v failures=%v", r.Identity, r.Failures)
	}
}
