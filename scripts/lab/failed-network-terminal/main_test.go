package main

import (
	"bytes"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"os"
	"strings"
	"testing"
)

func fixture(t *testing.T) (evidence, pins) {
	t.Helper()
	raw, err := os.ReadFile("testdata/cleanup.json")
	if err != nil {
		t.Fatal(err)
	}
	var e evidence
	if err = json.Unmarshal(raw, &e.Cleanup); err != nil {
		t.Fatal(err)
	}
	c := e.Cleanup.Command
	r := c.Disposal.Command.Recovery.Command.Resume
	p := pins{r.Identity.OperationID, r.Manifest.CheckpointID, c.StartOperationID, strings.Repeat("f", 32), strings.Repeat("b", 64)}
	e.Peer = hostruntime.DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: p.Peer, CommandSHA256: p.PeerCommand, DeleteOperationID: strings.Repeat("e", 32), ProfileSHA256: strings.Repeat("a", 64), DeletedAt: e.Cleanup.CompletedAt, RuntimeStopped: true, DisksRemoved: true}
	return e, p
}
func TestTypedReceiptsRequireEntireCleanupAndExactPeer(t *testing.T) {
	e, p := fixture(t)
	v, err := validate(e, p)
	if err != nil || v["cleanup_sha256"] == "" {
		t.Fatal(v, err)
	}
	for _, f := range []func(*evidence){func(e *evidence) { e.Cleanup.SourceCopiesRemoved = false }, func(e *evidence) { e.Cleanup.Command.Disposal.Command.Recovery.ResourcesDrained = false }, func(e *evidence) { e.Peer.DisksRemoved = false }, func(e *evidence) { e.Peer.CommandSHA256 = strings.Repeat("c", 64) }} {
		bad := e
		f(&bad)
		if _, err := validate(bad, p); err == nil {
			t.Fatal("accepted changed authority")
		}
	}
	if _, err := validate(e, d03); err == nil {
		t.Fatal("synthetic fixture accepted as real d03")
	}
}
func TestStrictInput(t *testing.T) {
	for _, raw := range []string{`{"cleanup":{},"cleanup":{}}`, `{"cleanup":{"x":1,"x":2}}`, `{} {}`, strings.Repeat(" ", 1<<20) + "{}"} {
		if run(strings.NewReader(raw), new(bytes.Buffer)) == nil {
			t.Fatal("accepted malformed input")
		}
	}
}
