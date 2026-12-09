package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

type fileStreamFake struct {
	runtimeFake
	calls   int
	invalid bool
}

func (f *fileStreamFake) FileStreamDiscover(ctx context.Context, q guestfilestream.Discovery, g executiongrant.Grant, p string) (guestfilestream.DiscoveryResult, error) {
	f.calls++
	h, _ := q.SHA256()
	r := guestfilestream.DiscoveryResult{Version: 2, Discovery: q, RequestSHA256: h, GuestBootID: "11111111-1111-1111-1111-111111111111", AgentEpoch: strings.Repeat("a", 32)}
	if f.invalid {
		r.AgentEpoch = ""
	}
	return r, nil
}
func (f *fileStreamFake) FileStreamControl(ctx context.Context, operation string, c guestfilestream.Command, d *guestfilestream.Descriptor, g executiongrant.Grant, p string) (guestfilestream.Status, error) {
	f.calls++
	h, _ := c.SHA256()
	out := guestfilestream.Status{Command: c, State: "reserved", Descriptor: &guestfilestream.Descriptor{Version: 2, TransferID: c.TransferID, CommandSHA256: h, Size: c.Size, ContentSHA256: c.ContentSHA256}}
	if operation == "release" {
		out.State = "released"
		out.Descriptor = nil
		out.Receipt = &guestfilestream.Receipt{Version: 2, TransferID: c.TransferID, CommandSHA256: h, State: "released", CompletedAt: time.Now().UTC()}
	}
	if f.invalid {
		out.Command.MachineGeneration++
	}
	return out, nil
}
func (f *fileStreamFake) FileStreamOpen(context.Context, string, guestfilestream.Command, guestfilestream.Descriptor, executiongrant.Grant, string) (net.Conn, error) {
	f.calls++
	return nil, errors.New("unavailable")
}
func (f *fileStreamFake) FileStreamRenew(context.Context, string, guestfilestream.Command, guestfilestream.Descriptor, executiongrant.Grant, string) error {
	f.calls++
	return nil
}
func fileStreamHelperFixture(t *testing.T) (guestfilestream.Command, *executiongrant.Signer) {
	t.Helper()
	now := time.Now().UTC()
	id := strings.Repeat("1", 32)
	c := guestfilestream.Command{Version: 2, Runtime: guestfilestream.Runtime{ProjectID: id, MachineID: id, AssignmentID: id, StartOperationID: id, StartCommandSHA256: strings.Repeat("2", 64), NodeID: "node-a", NodeGenerationSHA256: runtimeObservation().SHA256, MachineGeneration: 1, AssignmentEpoch: 1, GuestBootID: "11111111-1111-1111-1111-111111111111", AgentEpoch: id}, TransferID: id, Action: "put", Name: "file.bin", Size: 1, ContentSHA256: strings.Repeat("3", 64), IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	key, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	s, err := executiongrant.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	return c, s
}
func TestFileStreamHelperAuthorityBeforeGuestAndStrictResponses(t *testing.T) {
	c, signer := fileStreamHelperFixture(t)
	grant, err := signer.SignFileStream(executiongrant.FileStreamPrepareScope, c, nil, time.Now().UTC(), time.Now().UTC().Add(20*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"valid", "wrong-node", "wrong-generation", "wrong-scope", "unknown-field", "mixed-discovery", "query", "wrong-method", "invalid-result", "expired-after-generation"} {
		t.Run(scenario, func(t *testing.T) {
			fake := &fileStreamFake{}
			h := &runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: "node-a", PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) { return runtimeObservation(), nil }}
			q := fileStreamRequest{Operation: "prepare", Command: &c, Grant: grant}
			path := fileStreamPrefix + "control"
			method := "POST"
			switch scenario {
			case "wrong-node":
				h.trust.NodeID = "other"
			case "wrong-generation":
				h.generation = func(context.Context) (hostruntime.GenerationObservation, error) {
					return hostruntime.GenerationObservation{}, nil
				}
			case "wrong-scope":
				q.Operation = "release"
			case "mixed-discovery":
				q.Discovery = &guestfilestream.Discovery{}
			case "query":
				path += "?x=1"
			case "wrong-method":
				method = "GET"
			case "invalid-result":
				fake.invalid = true
			case "expired-after-generation":
				now := time.Now().UTC()
				q.Grant, err = signer.SignFileStream(executiongrant.FileStreamPrepareScope, c, nil, now, now.Add(40*time.Millisecond))
				if err != nil {
					t.Fatal(err)
				}
				h.generation = func(context.Context) (hostruntime.GenerationObservation, error) {
					time.Sleep(60 * time.Millisecond)
					return runtimeObservation(), nil
				}
			}
			raw, _ := json.Marshal(q)
			if scenario == "unknown-field" {
				raw = append(raw[:len(raw)-1], []byte(`,"path":"/host"}`)...)
			}
			request := httptest.NewRequest(method, path, bytes.NewReader(raw))
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			h.ServeHTTP(response, request)
			if scenario == "valid" {
				if response.Code != 200 || fake.calls != 1 {
					t.Fatal(response.Code, fake.calls)
				}
			} else {
				if response.Code == 200 {
					t.Fatal("invalid request succeeded")
				}
				if scenario != "invalid-result" && fake.calls != 0 {
					t.Fatal("invalid authority reached guest")
				}
			}
		})
	}
}
func TestFileStreamHelperDiscoveryAndUpgradePreconditions(t *testing.T) {
	c, signer := fileStreamHelperFixture(t)
	runtime := c.Runtime
	runtime.GuestBootID = ""
	runtime.AgentEpoch = ""
	q := guestfilestream.Discovery{Version: 2, Runtime: runtime, TransferID: c.TransferID, ChallengeID: strings.Repeat("4", 32)}
	now := time.Now().UTC()
	g, err := signer.SignFileStreamDiscovery(q, now, now.Add(20*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	fake := &fileStreamFake{}
	h := &runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: "node-a", PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) { return runtimeObservation(), nil }}
	raw, _ := json.Marshal(fileStreamRequest{Discovery: &q, Grant: g})
	request := httptest.NewRequest("POST", fileStreamPrefix+"discover", bytes.NewReader(raw))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.ServeHTTP(response, request)
	if response.Code != 200 || fake.calls != 1 {
		t.Fatal(response.Code, fake.calls)
	}
	hash, _ := c.SHA256()
	d := guestfilestream.Descriptor{Version: 2, TransferID: c.TransferID, CommandSHA256: hash, Size: c.Size, ContentSHA256: c.ContentSHA256}
	g, err = signer.SignFileStream(executiongrant.FileStreamWriteScope, c, &d, now, now.Add(20*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = json.Marshal(fileStreamRequest{Operation: "write", Command: &c, Descriptor: &d, Grant: g})
	request = httptest.NewRequest("POST", fileStreamPrefix+"open", bytes.NewReader(raw))
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	h.ServeHTTP(response, request)
	if response.Code != 400 || fake.calls != 1 {
		t.Fatal("upgrade omission reached guest", response.Code, fake.calls)
	}
}

func TestFileStreamHistoricalReleaseUsesExactGrantWithoutFreshGeneration(t *testing.T) {
	c, s := fileStreamHelperFixture(t)
	c.IssuedAt = c.IssuedAt.Add(-2 * time.Minute)
	c.ExpiresAt = c.ExpiresAt.Add(-2 * time.Minute)
	now := time.Now().UTC()
	g, err := s.SignFileStream(executiongrant.FileStreamReleaseScope, c, nil, now, now.Add(20*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	fake := &fileStreamFake{}
	h := &runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.NodeID, PublicKey: s.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) {
		t.Fatal("historical cleanup consulted fresh generation")
		return hostruntime.GenerationObservation{}, nil
	}}
	raw, _ := json.Marshal(fileStreamRequest{Operation: "release", Command: &c, Grant: g})
	request := httptest.NewRequest("POST", fileStreamPrefix+"control", bytes.NewReader(raw))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.ServeHTTP(response, request)
	if response.Code != 200 || fake.calls != 1 {
		t.Fatal(response.Code, fake.calls)
	}
}
