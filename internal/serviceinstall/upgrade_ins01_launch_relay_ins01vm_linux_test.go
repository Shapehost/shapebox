//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"testing"
	"time"
)

func ins01TestRelays(t *testing.T) (context.Context, ins01Relay, ins01Relay) {
	t.Helper()
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Skip("requires root relay credentials")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	t.Cleanup(cancel)
	a, b, err := newStageSocketPair()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); b.Close() })
	live := func(context.Context) bool { return true }
	return ctx, ins01Relay{a, os.Getpid(), live}, ins01Relay{b, os.Getpid(), live}
}

func TestINS01RelayFrames(t *testing.T) {
	ctx, a, b := ins01TestRelays(t)
	var q [32]byte
	for i, size := range []int{1, stagePacketLimit, stagePacketLimit + 1, stagePacketLimit * ins01FrameWindow, 65536, ins01FrameLimit} {
		seq := uint32(i + 1)
		raw := bytes.Repeat([]byte{byte(i + 1)}, size)
		done := make(chan error, 1)
		go func() { done <- a.send(ctx, seq, q, raw) }()
		got, err := b.receive(ctx, seq, q)
		if err != nil || !bytes.Equal(got, raw) || <-done != nil {
			t.Fatalf("frame %d failed", i)
		}
		q = sha256.Sum256(raw)
	}
}

func TestINS01RelayRejects(t *testing.T) {
	for _, mode := range []string{"peer", "sequence", "binding", "unknown", "short", "oversize", "digest", "empty", "lost", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			ctx, a, b := ins01TestRelays(t)
			var q [32]byte
			payload := []byte("bounded test")
			frame := ins01Frame{ins01FrameVersion, 1, q, uint32(len(payload)), sha256.Sum256(payload)}
			switch mode {
			case "peer":
				b.pid++
			case "sequence":
				frame.Sequence++
			case "binding":
				frame.Question[0] = 1
			case "short":
				frame.Size++
			case "oversize":
				frame.Size = ins01FrameLimit + 1
			case "digest":
				frame.Digest[1] ^= 1
			case "empty":
				frame.Size = 0
			case "lost":
				b.live = func(context.Context) bool { return false }
			}
			header, err := json.Marshal(frame)
			if mode == "unknown" {
				header = append(header[:len(header)-1], []byte(`,"x":1}`)...)
			}
			if err != nil || stageSend(ctx, a.socket, header) != nil || stageSend(ctx, a.socket, payload) != nil {
				t.Fatal("fixture transport")
			}
			if mode == "cancel" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			raw, err := b.receive(ctx, 1, q)
			if err != ErrRecoveryRequired || raw != nil {
				t.Fatal("delivered unauthorized frame")
			}
		})
	}
}
