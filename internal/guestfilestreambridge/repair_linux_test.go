//go:build linux

package guestfilestreambridge

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/guestfilestream"
)

// The repair operation carries only a RepairRequest and answers only a
// RepairReport bound to it (BRW-80).
func TestFileStreamBridgeRepairWire(t *testing.T) {
	c := command(nil)
	d := guestfilestream.Descriptor{}
	diag := &guestfilestream.RepairRequest{Version: guestfilestream.RepairVersion}
	target := &guestfilestream.RepairRequest{Version: guestfilestream.RepairVersion, RepairID: strings.Repeat("7", 32), Target: &guestfilestream.JournalFault{TransferID: c.TransferID, Entry: "stray", Kind: guestfilestream.JournalUnknownEntry}, DryRun: true}
	held := &guestfilestream.RepairRequest{Version: guestfilestream.RepairVersion, RepairID: strings.Repeat("7", 32), Target: &guestfilestream.JournalFault{TransferID: c.TransferID, Kind: guestfilestream.JournalHeldPending}}
	at := time.Now().UTC().Add(time.Minute)
	for _, q := range []Request{
		{Version: 2, Operation: "repair", ExpiresAt: at},
		{Version: 2, Operation: "repair", Repair: held, ExpiresAt: at},
		{Version: 2, Operation: "repair", Repair: diag, Command: &c, ExpiresAt: at},
		{Version: 2, Operation: "repair", Repair: diag, Descriptor: &d, ExpiresAt: at},
		{Version: 2, Operation: "repair", Repair: diag, Renew: true, ExpiresAt: at},
		{Version: 2, Operation: "lookup", Repair: diag, Command: &c, ExpiresAt: at},
	} {
		if q.Validate() == nil {
			t.Fatal("accepted", q.Operation)
		}
	}
	for _, q := range []*guestfilestream.RepairRequest{diag, target} {
		req := Request{Version: 2, Operation: "repair", Repair: q, ExpiresAt: at}
		if req.Validate() != nil {
			t.Fatal("refused a valid repair")
		}
		h, _ := req.SHA256()
		bad := Response{Version: 2, RequestSHA256: h, Accepted: true, Status: &guestfilestream.Status{}}
		if bad.ValidFor(req) {
			t.Fatal("repair answered with a status")
		}
	}
	// A repair report never answers a transfer operation.
	look := Request{Version: 2, Operation: "lookup", Command: &c, ExpiresAt: at}
	h, _ := look.SHA256()
	if (Response{Version: 2, RequestSHA256: h, Accepted: true, Repair: &guestfilestream.RepairReport{Version: 1}}).ValidFor(look) {
		t.Fatal("transfer operation answered with a repair report")
	}
}

func TestFileStreamBridgeRepairRoundTrip(t *testing.T) {
	c := command(nil)
	root := t.TempDir()
	os.Chmod(root, 0700)
	provider := func(context.Context) (string, string, error) { return c.GuestBootID, c.AgentEpoch, nil }
	engine, e := guestfilestream.NewEngine(root, provider)
	if e != nil {
		t.Fatal(e)
	}
	b, e := New(engine, provider)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { b.Close(context.Background()) })
	at := time.Now().UTC().Add(20 * time.Second)
	if r := control(t, b, Request{Version: 2, Operation: "prepare", Command: &c, ExpiresAt: at}); r.Status == nil {
		t.Fatal("prepare")
	}
	dir := filepath.Join(root, ".agents-cloud-file-stream")
	if err := os.WriteFile(filepath.Join(dir, c.TransferID, "stray"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	r := control(t, b, Request{Version: 2, Operation: "repair", Repair: &guestfilestream.RepairRequest{Version: guestfilestream.RepairVersion}, ExpiresAt: at})
	want := guestfilestream.JournalFault{TransferID: c.TransferID, Entry: "stray", Kind: guestfilestream.JournalUnknownEntry}
	if r.Repair == nil || len(r.Repair.Faults) != 1 || r.Repair.Faults[0] != want {
		t.Fatal("diagnosis", r.Repair)
	}
	q := &guestfilestream.RepairRequest{Version: guestfilestream.RepairVersion, RepairID: strings.Repeat("7", 32), Target: &want}
	r = control(t, b, Request{Version: 2, Operation: "repair", Repair: q, ExpiresAt: at})
	if r.Repair == nil || !r.Repair.Applied {
		t.Fatal("repair", r.Repair)
	}
	if _, err := os.Lstat(filepath.Join(dir, c.TransferID, "stray")); !os.IsNotExist(err) {
		t.Fatal("entry not moved", err)
	}
}
