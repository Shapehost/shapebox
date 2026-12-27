package localhelper

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// The upgraded socket carries one recovery only. Grant replies sign the
// phase and a fresh helper nonce. Runtime journal state
// determines which action is permissible under the owner lock.
type damageFrame struct {
	Version   int                                         `json:"version"`
	Phase     string                                      `json:"phase"`
	Operation string                                      `json:"operation_id"`
	Digest    string                                      `json:"command_sha256"`
	Challenge string                                      `json:"challenge,omitempty"`
	Grant     *executiongrant.Grant                       `json:"grant,omitempty"`
	Result    *hostruntime.CheckpointDamageRecoveryResult `json:"result,omitempty"`
}

const damageFrameLimit = hostruntime.CheckpointPrelaunchMaxBytes + 1024

func (f damageFrame) write(w io.Writer) error {
	data, err := json.Marshal(f)
	if err != nil || len(data) > damageFrameLimit {
		return executiongrant.ErrInvalid
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(data)))
	if _, err = w.Write(header[:]); err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

// Both peers use this same encoder. Round-trip equality also rejects
// duplicate keys, alternate casing, explicit nulls and trailing data.
func readDamageFrame(r io.Reader, limit uint32) (damageFrame, error) {
	var header [4]byte
	var f damageFrame
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return f, err
	}
	size := binary.BigEndian.Uint32(header[:])
	if size == 0 || size > limit || size > damageFrameLimit {
		return f, executiongrant.ErrInvalid
	}
	raw := make([]byte, size)
	if _, err := io.ReadFull(r, raw); err != nil {
		return f, err
	}
	if json.Unmarshal(raw, &f) != nil {
		return damageFrame{}, executiongrant.ErrInvalid
	}
	canonical, err := json.Marshal(f)
	if err != nil || !bytes.Equal(raw, canonical) {
		return damageFrame{}, executiongrant.ErrInvalid
	}
	return f, nil
}

type damageExchange struct {
	conn             net.Conn
	reader           io.Reader // includes bytes buffered during HTTP upgrade
	cmd              hostruntime.CheckpointDamageRecoveryCommand
	prepared, booted bool
	lastIssue        time.Time
}

func (x *damageExchange) accept(f damageFrame) bool {
	if f.Version != 1 || f.Digest == "" || f.Digest != x.cmd.SHA256() || f.Operation != x.cmd.Candidate.Identity.OperationID || f.Grant != nil {
		return false
	}
	if f.Phase == "result" {
		return f.Challenge == "" && f.Result != nil && !x.prepared && f.Result.ValidFor(x.cmd)
	}
	if !executiongrant.ValidDamageChallenge(f.Challenge) || !strings.HasPrefix(f.Challenge, f.Phase+":") || f.Result != nil || x.booted {
		return false
	}
	switch f.Phase {
	case "prepare":
		if x.prepared {
			return false
		}
		x.prepared = true
	case "boot":
		x.booted = true
		x.prepared = false
	default:
		return false
	}
	return true
}

type damageSigner func(context.Context, string, string, string) (executiongrant.Grant, error)

// The node receives either a previously observed result, a boot
// challenge, or preparation followed by boot. Never sign a changed or
// repeated challenge, even when the caller provides a permissive signer.
func (x *damageExchange) respond(ctx context.Context, sign damageSigner) (hostruntime.CheckpointDamageRecoveryResult, error) {
	var zero hostruntime.CheckpointDamageRecoveryResult
	stop := context.AfterFunc(ctx, func() { x.conn.Close() })
	defer stop()
	for {
		f, err := readDamageFrame(x.reader, damageFrameLimit)
		if err != nil || ctx.Err() != nil || !x.accept(f) {
			return zero, executiongrant.ErrInvalid
		}
		if f.Result != nil {
			return *f.Result, nil
		}
		if err = x.reply(ctx, f, sign); err != nil {
			return zero, err
		}
	}
}

func (x *damageExchange) reply(ctx context.Context, f damageFrame, sign damageSigner) error {
	bounded, cancel := context.WithTimeout(ctx, executiongrant.CheckpointMaxLifetime)
	defer cancel()
	stop := context.AfterFunc(bounded, func() { x.conn.Close() })
	defer stop()
	g, err := sign(bounded, f.Operation, f.Digest, f.Challenge)
	if err != nil || bounded.Err() != nil {
		return executiongrant.ErrInvalid
	}
	f.Grant = &g
	if err = f.write(x.conn); err != nil {
		return err
	}
	return bounded.Err()
}

// Called synchronously by the helper only after local verification.
// The caller supplies a verifier bound to independently observed trust.
func (x *damageExchange) challenge(ctx context.Context, phase, operation, digest string, verify func(executiongrant.Grant) error) (executiongrant.Grant, error) {
	var zero executiongrant.Grant
	var nonce [16]byte
	rand.Read(nonce[:])
	f := damageFrame{Version: 1, Challenge: phase + ":" + hex.EncodeToString(nonce[:]), Phase: phase, Operation: operation, Digest: digest}
	if ctx.Err() != nil || !x.accept(f) {
		return zero, executiongrant.ErrInvalid
	}
	bounded, cancel := context.WithTimeout(ctx, executiongrant.CheckpointMaxLifetime)
	defer cancel()
	stop := context.AfterFunc(bounded, func() { x.conn.Close() })
	defer stop()
	if err := f.write(x.conn); err != nil {
		return zero, err
	}
	reply, err := readDamageFrame(x.reader, 4096)
	g := reply.Grant
	reply.Grant = nil
	if err != nil || reply != f || g == nil || g.Payload.DamageChallenge != f.Challenge || !g.Payload.IssuedAt.After(x.lastIssue) || verify(*g) != nil || bounded.Err() != nil {
		return zero, executiongrant.ErrInvalid
	}
	x.lastIssue = g.Payload.IssuedAt
	return *g, nil
}
