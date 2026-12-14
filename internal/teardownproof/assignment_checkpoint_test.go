package teardownproof

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
)

func checkpointFixture() AssignmentHead {
	h := AssignmentHead{
		Anchor: AssignmentAnchor{NodeID: "node-1", InstallPlanSHA256: strings.Repeat("a", 64),
			GenerationSHA256: strings.Repeat("b", 64), Seq: 2},
		AssignmentsSHA256: strings.Repeat("c", 64),
	}
	for i := range h.Anchor.Hash {
		h.Anchor.Hash[i] = byte(i)
	}
	return h
}

func TestAssignmentCheckpointIndependentPin(t *testing.T) {
	const pin = "447aad4f302ef3a68d9a7fa0fb15d6acc7b7796d24811d79600ff44dec30505c"
	h := checkpointFixture()
	body, err := encodeAssignmentCheckpoint(h)
	if err != nil {
		t.Fatal(err)
	}
	a := h.Anchor
	got, err := decodeAssignmentCheckpoint(body, pin, a.NodeID, a.InstallPlanSHA256, a.GenerationSHA256)
	if err != nil || got != h {
		t.Fatalf("fixed checkpoint: %+v, %v", got, err)
	}
	clear(body)
	if got != h {
		t.Fatal("returned checkpoint borrowed input")
	}
	refuse := func(candidate AssignmentHead, digest string, scope AssignmentAnchor) {
		t.Helper()
		raw, err := encodeAssignmentCheckpoint(candidate)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := decodeAssignmentCheckpoint(raw, digest, scope.NodeID, scope.InstallPlanSHA256, scope.GenerationSHA256); err == nil || got != (AssignmentHead{}) {
			t.Fatalf("accepted substituted checkpoint or scope: %+v", got)
		}
	}
	for _, digest := range []string{"", strings.ToUpper(pin), pin[:63], strings.Repeat("0", 64)} {
		refuse(h, digest, a)
	}
	changed := h
	changed.Anchor.Seq--
	refuse(changed, pin, a)
	changed = h
	changed.Anchor.Hash[0]++
	refuse(changed, pin, a)
	changed = h
	changed.AssignmentsSHA256 = strings.Repeat("d", 64)
	refuse(changed, pin, a)
	scope := a
	scope.NodeID = "node-2"
	refuse(h, pin, scope)
	scope = a
	scope.InstallPlanSHA256 = a.GenerationSHA256
	refuse(h, pin, scope)
	scope = a
	scope.GenerationSHA256 = a.InstallPlanSHA256
	refuse(h, pin, scope)
}

func TestAssignmentCheckpointRejectsPinnedMalformedInput(t *testing.T) {
	refuse := func(raw []byte, scope AssignmentAnchor) {
		t.Helper()
		pin := fmt.Sprintf("%x", sha256.Sum256(raw))
		if got, err := decodeAssignmentCheckpoint(raw, pin, scope.NodeID, scope.InstallPlanSHA256, scope.GenerationSHA256); err == nil || got != (AssignmentHead{}) {
			t.Fatalf("malformed checkpoint returned %+v, %v", got, err)
		}
	}
	h := checkpointFixture()
	for _, change := range []func(*AssignmentHead){
		func(h *AssignmentHead) { h.Anchor.NodeID = "bad/id" },
		func(h *AssignmentHead) { h.Anchor.NodeID = strings.Repeat("n", 129) },
		func(h *AssignmentHead) { h.Anchor.InstallPlanSHA256 = "" },
		func(h *AssignmentHead) { h.Anchor.GenerationSHA256 = strings.Repeat("A", 64) },
		func(h *AssignmentHead) { h.Anchor.Seq = 0 },
		func(h *AssignmentHead) { h.Anchor.Seq = -1 },
		func(h *AssignmentHead) { h.Anchor.Seq = 16385 },
		func(h *AssignmentHead) { h.Anchor.Hash = [32]byte{} },
		func(h *AssignmentHead) { h.AssignmentsSHA256 = "bad" },
	} {
		candidate := h
		change(&candidate)
		if raw, err := encodeAssignmentCheckpoint(candidate); err == nil || raw != nil {
			t.Fatalf("encoded invalid head %+v", candidate)
		}
		raw, err := json.Marshal(candidate)
		if err != nil {
			t.Fatal(err)
		}
		refuse(raw, candidate.Anchor)
	}
	body, err := encodeAssignmentCheckpoint(h)
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{
		{`"Seq":2`, `"Seq":2,"Seq":2`},
		{`"Seq":2`, `"Seq":2,"extra":1`},
		{`"Seq":2`, `"seq":2`},
		{`"Seq":2`, `"Seq":null`},
		{`"Seq":2,`, ``},
		{`30,31]`, `30]`},
		{`30,31]`, `30,31,32]`},
		{`"node-1"`, `"node\u002d1"`},
	} {
		refuse(bytes.Replace(body, []byte(pair[0]), []byte(pair[1]), 1), h.Anchor)
	}
	for _, raw := range [][]byte{nil, body[:len(body)-1], append(bytes.Clone(body), '\n'), append(bytes.Clone(body), body...), bytes.Repeat([]byte(" "), maxAssignmentCheckpointBytes+1)} {
		refuse(raw, h.Anchor)
	}
}

func TestReadAssignmentCheckpointBounded(t *testing.T) {
	head := checkpointFixture()
	a := head.Anchor
	raw, err := encodeAssignmentCheckpoint(head)
	if err != nil {
		t.Fatal(err)
	}
	pin := fmt.Sprintf("%x", sha256.Sum256(raw))
	for _, name := range []string{"exact", "unbounded", "expired", "canceled during read", "short", "trailing", "overflow", "partial error", "no EOF", "invalid count"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			switch name {
			case "unbounded":
				ctx = context.Background()
			case "expired":
				cancel()
			}
			calls := 0
			read := func(c context.Context, b []byte) (int, error) {
				calls++
				if c != ctx || len(b) != maxAssignmentCheckpointBytes+1 || cap(b) != len(b) {
					t.Fatal("incorrect read bound")
				}
				n := copy(b, raw)
				switch name {
				case "canceled during read":
					cancel()
				case "short":
					return n - 1, io.EOF
				case "trailing":
					return n + 1, io.EOF
				case "overflow":
					return len(b), nil
				case "partial error":
					return n, io.ErrUnexpectedEOF
				case "no EOF":
					return n, nil
				case "invalid count":
					return -1, io.EOF
				}
				return n, io.EOF
			}
			got, err := ReadAssignmentCheckpoint(ctx, read, pin, a.NodeID, a.InstallPlanSHA256, a.GenerationSHA256)
			if name == "exact" {
				if got != head || err != nil || calls != 1 {
					t.Fatal("valid checkpoint", err, calls)
				}
				return
			}
			want := 1
			if name == "expired" || name == "unbounded" {
				want = 0
			}
			if err == nil || got != (AssignmentHead{}) || calls != want {
				t.Fatal("invalid checkpoint", err, calls)
			}
		})
	}
}
