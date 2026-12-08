//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestfile"
	"github.com/shapehost/shapebox/internal/guestprotocol"
)

type fileBackendFake struct {
	fakePersistent
	sends     int
	incapable bool
	lost      bool
	wait      bool
	entered   chan struct{}
}

func (f *fileBackendFake) Exec(ctx context.Context, r guestprotocol.Request) (guestprotocol.Response, error) {
	if r.Op == "ready" {
		caps := []string{guestfile.Capability}
		if f.incapable {
			caps = nil
		}
		return guestprotocol.Response{Version: 1, ID: r.ID, Capabilities: caps}, nil
	}
	f.sends++
	if f.wait {
		close(f.entered)
		<-ctx.Done()
		return guestprotocol.Response{}, ctx.Err()
	}
	if f.lost {
		return guestprotocol.Response{}, errors.New("lost")
	}
	c := *r.File
	hash, _ := c.SHA256()
	now := time.Now().UTC()
	out := guestfile.Result{Version: 1, FileID: c.FileID, CommandSHA256: hash, Status: "completed", Size: c.Size, ContentSHA256: c.ContentSHA256, StartedAt: now, CompletedAt: now}
	if c.Action == guestfile.ActionGet {
		out.Data = []byte{0, 1, 255}
		out.Size = len(out.Data)
		out.ContentSHA256 = guestfile.ContentHash(out.Data)
	}
	return guestprotocol.Response{Version: 1, ID: r.ID, File: &out}, nil
}
func fileFixture(t *testing.T) (*PersistentManager, *fileBackendFake, guestfile.Command, *executiongrant.Signer) {
	m, _, e, s := execFixture(t)
	b := &fileBackendFake{}
	m.session = b
	c := guestfile.Command{Version: 1, FileID: e.ExecID, ProjectID: e.ProjectID, MachineID: e.MachineID, AssignmentID: e.AssignmentID, StartOperationID: e.StartOperationID, StartCommandSHA256: e.StartCommandSHA256, NodeID: e.NodeID, NodeGenerationSHA256: e.NodeGenerationSHA256, MachineGeneration: 1, AssignmentEpoch: 1, Action: "put", Name: "binary", Data: []byte{0, 1, 255}, Size: 3, ContentSHA256: guestfile.ContentHash([]byte{0, 1, 255}), TimeoutMS: 30000, IssuedAt: e.IssuedAt, ExpiresAt: e.ExpiresAt}
	return m, b, c, s
}
func fileGrant(t *testing.T, c guestfile.Command, s *executiongrant.Signer) executiongrant.Grant {
	t.Helper()
	h, e := c.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	g, e := s.SignFile(h, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, c.FileID, time.Now().UTC())
	if e != nil {
		t.Fatal(e)
	}
	return g
}
func TestGuestFileReplayBindingAndPrivacy(t *testing.T) {
	m, b, c, s := fileFixture(t)
	g := fileGrant(t, c, s)
	r, e := m.File(context.Background(), c, g, s.PublicKey())
	if e != nil || r.Status != "completed" || b.sends != 1 {
		t.Fatal(r, e)
	}
	m.session = nil
	m.execActive = nil
	again, e := m.File(context.Background(), c, g, s.PublicKey())
	if e != nil || !reflect.DeepEqual(r, again) || b.sends != 1 {
		t.Fatal(again, e)
	}
	changed := c
	changed.Name = "other"
	if _, e = m.File(context.Background(), changed, fileGrant(t, changed, s), s.PublicKey()); !errors.Is(e, ErrProfileConflict) {
		t.Fatal(e)
	}
	dir := filepath.Join(m.p.Workspace, "guest-files")
	raw, e := os.ReadFile(filepath.Join(dir, c.FileID+".intent.json"))
	if e != nil {
		t.Fatal(e)
	}
	var intent map[string]any
	if e = decode(raw, &intent); e != nil {
		t.Fatal(e)
	}
	if _, ok := intent["data"]; ok {
		t.Fatal("payload in intent")
	}
	if _, e = fileInventory(context.Background(), dir, c.PayloadExpiresAt()); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(filepath.Join(dir, c.FileID+".result.json")); !os.IsNotExist(e) {
		t.Fatal("result retained", e)
	}
}
func TestGuestFileUnknownNeverResendsAndMissingCapability(t *testing.T) {
	for _, incapable := range []bool{false, true} {
		t.Run(map[bool]string{false: "lost", true: "capability"}[incapable], func(t *testing.T) {
			m, b, c, s := fileFixture(t)
			b.lost = true
			b.incapable = incapable
			g := fileGrant(t, c, s)
			r, e := m.File(context.Background(), c, g, s.PublicKey())
			if e != nil {
				t.Fatal(e)
			}
			expected := "unknown"
			if incapable {
				expected = "rejected"
			}
			if r.Status != expected {
				t.Fatal(r)
			}
			again, e := m.File(context.Background(), c, g, s.PublicKey())
			if e != nil || !reflect.DeepEqual(r, again) {
				t.Fatal(again, e)
			}
			want := 1
			if incapable {
				want = 0
			}
			if b.sends != want {
				t.Fatal(b.sends)
			}
		})
	}
}
func TestGuestFileCancellationSharesLifecycleFence(t *testing.T) {
	m, b, c, s := fileFixture(t)
	b.wait = true
	b.entered = make(chan struct{})
	g := fileGrant(t, c, s)
	done := make(chan error, 1)
	go func() {
		r, e := m.File(context.Background(), c, g, s.PublicKey())
		if e == nil && r.Status != "unknown" {
			e = errors.New("not unknown")
		}
		done <- e
	}()
	select {
	case <-b.entered:
	case <-time.After(time.Second):
		t.Fatal("not entered")
	}
	m.mu.Lock()
	if !m.guestExecPending() {
		t.Fatal("missing lifecycle fence")
	}
	e := m.cancelGuestExec()
	m.mu.Unlock()
	if e != nil {
		t.Fatal(e)
	}
	if e = <-done; e != nil {
		t.Fatal(e)
	}
}
func TestGuestFileUnfinishedIntentAndAuthorityNeverSend(t *testing.T) {
	m, b, c, s := fileFixture(t)
	h, _ := c.SHA256()
	dir, e := fileDirectory(m.p.Workspace)
	if e != nil {
		t.Fatal(e)
	}
	in := guestFileIntent{1, c.FileID, h, c.StartOperationID, time.Now().UTC(), c.PayloadExpiresAt()}
	if e = writeExclusive(dir, c.FileID+".intent.json", in); e != nil {
		t.Fatal(e)
	}
	r, e := m.File(context.Background(), c, fileGrant(t, c, s), s.PublicKey())
	if e != nil || r.Status != "unknown" || r.ErrorCode != "intent_without_result" || b.sends != 0 {
		t.Fatal(r, e, b.sends)
	}
	bad := fileGrant(t, c, s)
	bad.Signature = "invalid"
	if _, e = m.File(context.Background(), c, bad, s.PublicKey()); e == nil {
		t.Fatal("unsigned replay accepted")
	}
}
func TestGuestFilePartialResultExpiresWithoutRedispatch(t *testing.T) {
	m, b, c, s := fileFixture(t)
	c.IssuedAt = time.Now().UTC().Add(-30 * time.Minute)
	c.ExpiresAt = c.IssuedAt.Add(5 * time.Minute)
	h, _ := c.SHA256()
	dir, e := fileDirectory(m.p.Workspace)
	if e != nil {
		t.Fatal(e)
	}
	in := guestFileIntent{1, c.FileID, h, c.StartOperationID, c.IssuedAt, c.PayloadExpiresAt()}
	if e = writeExclusive(dir, c.FileID+".intent.json", in); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(dir, c.FileID+".expired.json"), []byte(`{"status":`), 0600); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, c.FileID+".result.json")
	if e = os.WriteFile(path, []byte(`{"data":"private-partial`), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = fileInventory(context.Background(), dir, c.PayloadExpiresAt()); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(path); !os.IsNotExist(e) {
		t.Fatal("partial payload retained", e)
	}
	// Permanent intent remains, so even a historical request cannot redispatch.
	r, e := m.File(context.Background(), c, fileGrant(t, c, s), s.PublicKey())
	if e != nil || r.Status != "rejected" || b.sends != 0 {
		t.Fatal(r, e, b.sends)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e = fileInventory(ctx, dir, time.Now()); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
}
