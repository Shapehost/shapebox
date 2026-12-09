package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestdesktop"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type desktopFake struct {
	runtimeFake
	calls int
}

func (f *desktopFake) DesktopDiscover(ctx context.Context, q guestdesktop.Discovery, g executiongrant.Grant, p string) (guestdesktop.DiscoveryResult, error) {
	f.calls++
	hash, _ := q.SHA256()
	return guestdesktop.DiscoveryResult{Version: 1, Discovery: q, RequestSHA256: hash, Epochs: guestdesktop.Epochs{GuestBootID: "11111111-1111-1111-1111-111111111111", AgentEpoch: strings.Repeat("a", 32), DesktopEpoch: strings.Repeat("b", 32)}}, nil
}
func (f *desktopFake) DesktopOpen(context.Context, guestdesktop.Open, executiongrant.Grant, string) (net.Conn, error) {
	f.calls++
	return nil, hostruntime.ErrInvalid
}
func (f *desktopFake) DesktopRenew(context.Context, guestdesktop.Renew, executiongrant.Grant, string) error {
	f.calls++
	return nil
}
func TestDesktopHelperFreshAuthorityAndStrictBody(t *testing.T) {
	observed := runtimeObservation()
	q := guestdesktop.Discovery{Version: 1, Runtime: guestdesktop.Runtime{ProjectID: strings.Repeat("1", 32), MachineID: strings.Repeat("2", 32), AssignmentID: strings.Repeat("3", 32), StartOperationID: strings.Repeat("4", 32), StartCommandSHA256: strings.Repeat("5", 64), NodeID: "node-a", NodeGenerationSHA256: observed.SHA256, MachineGeneration: 1, AssignmentEpoch: 1}, Policy: guestdesktop.FixedPolicy(), SessionID: strings.Repeat("6", 32), ChallengeID: strings.Repeat("7", 32), Mode: guestdesktop.ModeView}
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	g, e := signer.SignDesktopDiscovery(q, time.Now().UTC())
	if e != nil {
		t.Fatal(e)
	}
	for _, scenario := range []string{"valid", "generation", "wrong-node", "wrong-scope", "unknown-field", "mixed", "query"} {
		t.Run(scenario, func(t *testing.T) {
			fake := &desktopFake{}
			h := &runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: "node-a", PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) { return observed, nil }}
			in := desktopRequest{Discovery: &q, Grant: g}
			path := desktopPrefix + "discover"
			if scenario == "wrong-node" {
				h.trust.NodeID = "other"
			}
			if scenario == "wrong-scope" {
				in.Grant.Payload.Scope = executiongrant.DesktopOpenScope
			}
			if scenario == "generation" {
				h.generation = func(context.Context) (hostruntime.GenerationObservation, error) {
					return hostruntime.GenerationObservation{}, nil
				}
			}
			if scenario == "mixed" {
				in.Renew = &guestdesktop.Renew{}
			}
			if scenario == "query" {
				path += "?x=1"
			}
			raw, _ := json.Marshal(in)
			if scenario == "unknown-field" {
				raw = append(raw[:len(raw)-1], []byte(`,"endpoint":"evil"}`)...)
			}
			r := httptest.NewRequest("POST", path, bytes.NewReader(raw))
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if scenario == "valid" {
				if w.Code != 200 || fake.calls != 1 {
					t.Fatal(w.Code, fake.calls)
				}
			} else if w.Code == 200 || fake.calls != 0 {
				t.Fatal("invalid authority reached guest", w.Code, fake.calls)
			}
		})
	}
}

func TestDesktopErrorClassificationDoesNotExposeWrappedPayload(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{nil, "identity_mismatch"}, {hostruntime.ErrBusy, "busy"},
		{hostruntime.ErrInvalid, "invalid"}, {hostruntime.ErrRecoveryRequired, "recovery_required"},
		{hostruntime.ErrGenerationConflict, "generation_conflict"}, {hostruntime.ErrProfileConflict, "profile_conflict"},
		{hostruntime.ErrFenced, "fenced"}, {hostruntime.ErrNotFound, "not_found"},
		{context.Canceled, "canceled"}, {context.DeadlineExceeded, "deadline"},
		{errors.New("private token /path https://secret"), "unavailable"},
	} {
		err := tc.err
		if err != nil {
			err = fmt.Errorf("private grant payload: %w", err)
		}
		if got := desktopErrorClass(err); got != tc.want {
			t.Fatalf("classification %q want %q", got, tc.want)
		}
	}
}
