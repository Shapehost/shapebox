//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"os"
)

// Provisioning uses a separate root-only Unix SEQPACKET channel. Every
// packet, including the flow-control receipts, carries the sending process's
// kernel credentials. There is no fallback to argv, environment or stdin.
//
// The receiver never dispatches a prefix. A response is bound to the exact
// request digest. A successful frame transfer says nothing about whether
// that request is authorized.
const (
	ins01FrameLimit   = 2 << 20
	ins01FrameWindow  = 8
	ins01FrameVersion = "INS01/v1"
)

type ins01Relay struct {
	socket *os.File
	pid    int
	live   func(context.Context) bool
}

type ins01Frame struct {
	Domain   string
	Sequence uint32
	Question [32]byte
	Size     uint32
	Digest   [32]byte
}

func (r ins01Relay) intact(ctx context.Context) bool {
	return r.pid > 1 && r.socket != nil && r.live != nil && !upgradeReviewExpired(ctx) && r.live(ctx) && !upgradeReviewExpired(ctx)
}
func (f ins01Frame) matches(seq uint32, q [32]byte) bool {
	return f.Domain == ins01FrameVersion && seq > 0 && seq <= 512 && f.Sequence == seq && f.Question == q && f.Size > 0 && f.Size <= ins01FrameLimit && f.Digest != ([32]byte{})
}
func (f ins01Frame) ack(offset int) []byte {
	raw, _ := json.Marshal(f)
	var at [4]byte
	binary.BigEndian.PutUint32(at[:], uint32(offset))
	v := sha256.Sum256(append(raw, at[:]...))
	return v[:]
}

func (r ins01Relay) send(ctx context.Context, seq uint32, q [32]byte, raw []byte) error {
	if !r.intact(ctx) || len(raw) == 0 || len(raw) > ins01FrameLimit {
		return ErrRecoveryRequired
	}
	f := ins01Frame{ins01FrameVersion, seq, q, uint32(len(raw)), sha256.Sum256(raw)}
	header, err := json.Marshal(f)
	if err != nil || !f.matches(seq, q) || stageSend(ctx, r.socket, header) != nil {
		return ErrRecoveryRequired
	}
	for offset := 0; offset < len(raw); {
		end := min(offset+stagePacketLimit, len(raw))
		if stageSend(ctx, r.socket, raw[offset:end]) != nil {
			return ErrRecoveryRequired
		}
		offset = end
		if offset == len(raw) || offset%(ins01FrameWindow*stagePacketLimit) == 0 {
			got, err := stageReceive(ctx, r.socket, r.pid)
			if err != nil || !bytes.Equal(got, f.ack(offset)) {
				return ErrRecoveryRequired
			}
		}
	}
	if !r.intact(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}

func (r ins01Relay) receive(ctx context.Context, seq uint32, q [32]byte) ([]byte, error) {
	if !r.intact(ctx) {
		return nil, ErrRecoveryRequired
	}
	header, err := stageReceive(ctx, r.socket, r.pid)
	var f ins01Frame
	if err != nil || json.Unmarshal(header, &f) != nil || !f.matches(seq, q) {
		return nil, ErrRecoveryRequired
	}
	canonical, err := json.Marshal(f)
	if err != nil || !bytes.Equal(canonical, header) {
		return nil, ErrRecoveryRequired
	}
	raw := make([]byte, 0, int(f.Size))
	for len(raw) < int(f.Size) {
		packet, err := stageReceive(ctx, r.socket, r.pid)
		if err != nil || len(packet) != min(stagePacketLimit, int(f.Size)-len(raw)) {
			return nil, ErrRecoveryRequired
		}
		raw = append(raw, packet...)
		if len(raw) == int(f.Size) {
			if sha256.Sum256(raw) != f.Digest || !r.intact(ctx) {
				return nil, ErrRecoveryRequired
			}
		}
		if len(raw) == int(f.Size) || len(raw)%(ins01FrameWindow*stagePacketLimit) == 0 {
			if stageSend(ctx, r.socket, f.ack(len(raw))) != nil {
				return nil, ErrRecoveryRequired
			}
		}
	}
	if !r.intact(ctx) {
		return nil, ErrRecoveryRequired
	}
	return raw, nil
}
