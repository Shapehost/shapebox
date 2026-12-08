package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestfilestream"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type warmFake struct{ fileStreamFake }

func (f *warmFake) FileStreamWarmCleanup(ctx context.Context, op string, w guestfilestream.WarmCleanup, g executiongrant.Grant, p string) (guestfilestream.Status, error) {
	return f.FileStreamControl(ctx, op, w.Command, nil, g, p)
}
func TestWarmCleanupDedicatedScopeAndExactOriginalReceipt(t *testing.T) {
	c, s := fileStreamHelperFixture(t)
	target := c.Runtime
	target.MachineGeneration++
	target.AssignmentID = strings.Repeat("4", 32)
	target.StartOperationID = strings.Repeat("5", 32)
	target.StartCommandSHA256 = strings.Repeat("6", 64)
	w := guestfilestream.WarmCleanup{Version: 1, Command: c, Target: target, Chain: []guestfilestream.WarmCleanupHop{{Source: c.Runtime, Target: target, CheckpointID: strings.Repeat("7", 32), ManifestSHA256: strings.Repeat("8", 64)}}}
	for _, tc := range []struct {
		name, op string
		bad      bool
		code     int
	}{{"release", "release", false, 200}, {"lookup", "lookup", false, 200}, {"data forbidden", "read", false, 403}, {"changed target", "release", true, 403}} {
		t.Run(tc.name, func(t *testing.T) {
			scope := executiongrant.FileStreamWarmReleaseScope
			if tc.op == "lookup" {
				scope = executiongrant.FileStreamWarmLookupScope
			}
			g, e := s.SignFileStreamWarm(scope, w, time.Now().UTC(), time.Now().UTC().Add(20*time.Second))
			if e != nil {
				t.Fatal(e)
			}
			q := w
			if tc.bad {
				q.Target.StartCommandSHA256 = strings.Repeat("9", 64)
			}
			fake := &warmFake{}
			h := &runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.NodeID, PublicKey: s.PublicKey()}}
			raw, _ := json.Marshal(FileStreamWarmCleanupRequest{tc.op, q, g})
			request := httptest.NewRequest("POST", fileStreamWarmPath, bytes.NewReader(raw))
			request.Header.Set("Content-Type", "application/json")
			out := httptest.NewRecorder()
			h.serveFileStreamWarm(out, request)
			if out.Code != tc.code {
				t.Fatal(out.Code, out.Body.String())
			}
			if tc.code != 200 && fake.calls != 0 {
				t.Fatal("invalid authority invoked executor")
			}
			if tc.code == 200 {
				var result guestfilestream.Status
				if json.Unmarshal(out.Body.Bytes(), &result) != nil || !result.ValidFor(c) {
					t.Fatal("original receipt binding")
				}
			}
		})
	}
}
