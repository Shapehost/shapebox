package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

type publicationAbortFake struct {
	publicationImportFake
	aborts  atomic.Int64
	lookups atomic.Int64
}

func (f *publicationAbortFake) AbortPublicationRestore(_ context.Context, a hostruntime.PublicationImportAbort) (hostruntime.PublicationImportAbortReceipt, error) {
	f.aborts.Add(1)
	return hostruntime.PublicationImportAbortReceipt{Version: 1, Abort: a, RemovedAt: time.Now().UTC()}, nil
}
func (f *publicationAbortFake) LookupPublicationRestoreAbort(_ context.Context, a hostruntime.PublicationImportAbort) (hostruntime.PublicationImportAbortReceipt, bool, error) {
	f.lookups.Add(1)
	return hostruntime.PublicationImportAbortReceipt{Version: 1, Abort: a, RemovedAt: time.Now().UTC()}, true, nil
}
func TestPublicationImportAbortAuthorityWithoutCurrentGeneration(t *testing.T) {
	for _, mode := range []string{"valid", "scope", "hash", "abort-operation", "node", "expired", "spec", "unknown"} {
		t.Run(mode, func(t *testing.T) {
			command, _ := publicationImportFixture(t)
			spec, e := command.PublicationRestoreSpec()
			if e != nil {
				t.Fatal(e)
			}
			abort := hostruntime.PublicationImportAbort{Spec: spec, AbortOperationID: strings.Repeat("4", 32), RequestedAt: time.Now().UTC().Add(-time.Second)}
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			grant, e := signer.SignPublicationRestoreAbort(abort.SHA256(), command.NodeID, command.NodeGeneration, abort.AbortOperationID, time.Now().UTC())
			if e != nil {
				t.Fatal(e)
			}
			in := RuntimePublicationRestoreAbortRequest{Command: command, Abort: abort, Grant: grant}
			switch mode {
			case "scope":
				in.Grant, _ = signer.Sign(command.SHA256(), command.NodeID, command.NodeGeneration, command.OperationID, time.Now().UTC())
			case "hash":
				in.Grant, _ = signer.SignPublicationRestoreAbort(strings.Repeat("0", 64), command.NodeID, command.NodeGeneration, abort.AbortOperationID, time.Now().UTC())
			case "abort-operation":
				in.Grant, _ = signer.SignPublicationRestoreAbort(abort.SHA256(), command.NodeID, command.NodeGeneration, strings.Repeat("3", 32), time.Now().UTC())
			case "node":
				in.Command.NodeID = "other"
			case "expired":
				in.Grant, _ = signer.SignPublicationRestoreAbort(abort.SHA256(), command.NodeID, command.NodeGeneration, abort.AbortOperationID, time.Now().UTC().Add(-time.Hour))
			case "spec":
				in.Abort.Spec.Restore.OperationID = strings.Repeat("3", 32)
			}
			raw, _ := json.Marshal(in)
			if mode == "unknown" {
				raw = append(raw[:len(raw)-1], []byte(`,"host_path":"/foreign"}`)...)
			}
			fake := &publicationAbortFake{}
			h := &runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: command.NodeID, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) {
				t.Fatal("historical cleanup requested current generation")
				return hostruntime.GenerationObservation{}, nil
			}}
			r := httptest.NewRequest(http.MethodPost, publicationRestorePrefix+"abort", bytes.NewReader(raw))
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.servePublicationRestore(w, r)
			if mode == "valid" {
				if w.Code != 200 || fake.aborts.Load() != 1 {
					t.Fatal(w.Code, w.Body.String())
				}
				var got hostruntime.PublicationImportAbortReceipt
				if json.Unmarshal(w.Body.Bytes(), &got) != nil || !got.ValidFor(abort) {
					t.Fatal("receipt mismatch")
				}
			} else if w.Code < 400 || fake.aborts.Load() != 0 {
				t.Fatal("invalid abort accepted", w.Code)
			}
		})
	}
}
func TestPublicationImportAbortLookupHistoricalBinding(t *testing.T) {
	command, _ := publicationImportFixture(t)
	spec, _ := command.PublicationRestoreSpec()
	abort := hostruntime.PublicationImportAbort{Spec: spec, AbortOperationID: strings.Repeat("4", 32), RequestedAt: time.Now().UTC().Add(-time.Second)}
	fake := &publicationAbortFake{}
	h := &runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: command.NodeID}}
	raw, _ := json.Marshal(map[string]any{"command": command, "abort": abort})
	r := httptest.NewRequest(http.MethodPost, publicationRestorePrefix+"abort-lookup", bytes.NewReader(raw))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.servePublicationRestore(w, r)
	var got struct {
		Version     int                                       `json:"version"`
		AbortSHA256 string                                    `json:"abort_sha256"`
		Found       bool                                      `json:"found"`
		Receipt     hostruntime.PublicationImportAbortReceipt `json:"receipt"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Version != 1 || !got.Found || got.AbortSHA256 != abort.SHA256() || !got.Receipt.ValidFor(abort) || fake.aborts.Load() != 0 || fake.lookups.Load() != 1 {
		t.Fatal("historical lookup mismatch", w.Code, w.Body.String())
	}
}
