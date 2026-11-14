//go:build linux

package main

import (
	"encoding/json"
	"github.com/ccycv/agents-cloud/internal/guestfilestream"
	"strings"
	"testing"
	"time"
)

func TestObservationBindsPreparedAndReleasedEvidence(t *testing.T) {
	id := strings.Repeat("a", 32)
	hash := strings.Repeat("b", 64)
	now := time.Now().UTC()
	c := guestfilestream.Command{Version: 2, Runtime: guestfilestream.Runtime{GuestBootID: "11111111-1111-1111-1111-111111111111", AgentEpoch: id, ProjectID: id, MachineID: id, AssignmentID: id, StartOperationID: id, StartCommandSHA256: hash, NodeID: "node-a", NodeGenerationSHA256: hash, MachineGeneration: 1, AssignmentEpoch: 1}, TransferID: id, Action: "get", Name: "file", MaxBytes: 64, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	ch, _ := c.SHA256()
	d := guestfilestream.Descriptor{Version: 2, TransferID: id, CommandSHA256: ch, Size: 1, ContentSHA256: hash}
	in := input{c, d}
	prepared, _ := json.Marshal(map[string]any{"command": c, "descriptor": d})
	base := now.Format(time.RFC3339Nano) + "\n1 2 1 1 0 600\n" + string(prepared) + "\nnull\n"
	out, e := parse([]byte(base), in)
	if e != nil || out.Payload["present"] != true {
		t.Fatal("valid prepared rejected", e)
	}
	for _, bad := range []string{strings.Replace(base, "1 2 1 1 0 600", "1 2 1 2 0 600", 1), strings.Replace(base, id, strings.Repeat("c", 32), 1), strings.Replace(base, "null\n", "{}\n", 1)} {
		if _, e = parse([]byte(bad), in); e == nil {
			t.Fatal("invalid evidence accepted")
		}
	}
	dh, _ := d.SHA256()
	r := guestfilestream.Receipt{Version: 2, TransferID: id, CommandSHA256: ch, DescriptorSHA256: dh, State: "released", CompletedAt: now}
	released, _ := json.Marshal(map[string]any{"command": c, "descriptor": d, "receipt": r})
	if _, e = parse([]byte(now.Format(time.RFC3339Nano)+"\nabsent\n"+string(prepared)+"\n"+string(released)+"\n"), in); e != nil {
		t.Fatal(e)
	}
}
