package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestHistoricalHelperExactRoutes(t *testing.T) {
	for _, action := range []string{"ordinary-resume-recovery-prepare", "ordinary-resume-recovery", "ordinary-resume-recovery-lookup", "transition-resume-lookup", "resume-retirement-lookup", "resume-retirement-prepare", "resume-retirement", "resume-disposal-lookup", "resume-disposal-prepare", "resume-disposal"} {
		path := checkpointPrefix + action
		if !historicalHelperRoute(httptest.NewRequest("POST", path, nil)) {
			t.Fatal(path)
		}
		for _, method := range []string{"GET", "PUT", "DELETE", "HEAD", "OPTIONS"} {
			if historicalHelperRoute(httptest.NewRequest(method, path, nil)) {
				t.Fatal(method, path)
			}
		}
		for _, suffix := range []string{"/", "?", "?x=y", "/extra"} {
			if historicalHelperRoute(httptest.NewRequest("POST", path+suffix, nil)) {
				t.Fatal(path + suffix)
			}
		}
		if historicalHelperRoute(httptest.NewRequest("POST", strings.Replace(path, "v1", "%761", 1), nil)) {
			t.Fatal("encoded alias")
		}
	}
	for _, path := range []string{"/v1/probe", "/v1/generation", "/v1/smoke", "/v1/operator/runtime-recover", "/v1/linux-runtime/start", checkpointPrefix + "transition-resume", checkpointPrefix + "transition-resume-prepare", checkpointPrefix + "resume", checkpointPrefix + "cleanup", checkpointPrefix + "collect", checkpointPrefix + "cold-resume"} {
		if historicalHelperRoute(httptest.NewRequest("POST", path, nil)) {
			t.Fatal("ordinary route", path)
		}
	}
	if Serve(context.Background(), Config{HistoricalRecovery: &hostruntime.RetainedRecoveryBinding{}}) == nil {
		t.Fatal("ordinary helper accepted recovery config")
	}
}

func TestHistoricalHelperLookupGenerationBinding(t *testing.T) {
	for _, phase := range []string{"retirement", "disposal"} {
		for _, matching := range []bool{true, false} {
			var h runtimeHandler
			var input any
			var calls *int
			if phase == "retirement" {
				command := retirementHelperCommand()
				fake := &retirementHelperFake{}
				h = runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: command.Resume.Manifest.Source.NodeID}, historicalGeneration: command.Resume.Identity.NodeGenerationSHA256}
				input = checkpointResumeRetirementLookupRequest{command}
				calls = &fake.calls
			} else {
				command := disposalHelperCommand()
				fake := &disposalHelperFake{}
				h = runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: command.Retirement.Command.Resume.Manifest.Source.NodeID}, historicalGeneration: command.Retirement.Command.Resume.Identity.NodeGenerationSHA256}
				input = checkpointResumeDisposalLookupRequest{command}
				calls = &fake.calls
			}
			if !matching {
				h.historicalGeneration = strings.Repeat("f", 64)
			}
			raw, _ := json.Marshal(input)
			for i := 0; i < 2; i++ {
				r := httptest.NewRequest("POST", checkpointPrefix+"resume-"+phase+"-lookup", bytes.NewReader(raw))
				r.Header.Set("Content-Type", "application/json")
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if matching && (w.Code != http.StatusOK || *calls != i+1) {
					t.Fatal("exact replay rejected", phase, w.Code)
				}
				if !matching && (w.Code != http.StatusForbidden || *calls != 0) {
					t.Fatal("foreign generation invoked", phase, w.Code)
				}
			}
		}
	}
}
