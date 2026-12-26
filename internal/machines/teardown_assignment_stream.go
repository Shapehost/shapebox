//go:build unix

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net"
	"time"
)

// All paths, the current digest and the signer come from the witness
// operator. Only the nonce and node ID cross the request stream.
func servePinnedAssignmentWitness(ctx context.Context, conn net.Conn, snapshot, pins, replay string, pin, key [32]byte, sign teardownReviewSigner, intact func(context.Context) bool) error {
	return serveAssignmentWitness(ctx, conn, func(step context.Context, node string, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
		if intact == nil || !intact(step) {
			return teardownAssignmentAnchor{}, nil, ErrConflict
		}
		head, sig, err := replyAssignmentOnce(step, snapshot, pins, replay, pin, key, sign, node, nonce)
		if err != nil || !intact(step) {
			return teardownAssignmentAnchor{}, nil, ErrConflict
		}
		return head, sig, nil
	})
}

func assignmentWireHead(head teardownAssignmentAnchor, node string) bool {
	return head.NodeID == node && head.WithinReviewLimit() && head.Hash != [32]byte{} && commandHash.MatchString(head.InstallPlanSHA256) && commandHash.MatchString(head.GenerationSHA256)
}

// Consume one preconnected private Unix stream, including on refusal.
// EOF delimits the node ID and the canonical JSON following the signature.
func serveAssignmentWitness(ctx context.Context, conn net.Conn, reply func(context.Context, string, [32]byte) (teardownAssignmentAnchor, []byte, error)) error {
	if conn == nil || conn == (*net.UnixConn)(nil) {
		return ErrConflict
	}
	defer conn.Close()
	if ctx == nil || reply == nil {
		return ErrConflict
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	stream, stop, err := coldStreamDeadline(ctx, conn)
	if err != nil {
		return ErrConflict
	}
	defer stop()
	raw, err := io.ReadAll(io.LimitReader(stream, 32+128+1))
	if err != nil || len(raw) <= 32 || len(raw) > 32+128 || [32]byte(raw) == [32]byte{} || !reviewIdentity.Match(raw[32:]) || !pairedCustodyLive(ctx) {
		return ErrConflict
	}
	node := string(raw[32:])
	head, sig, err := reply(ctx, node, [32]byte(raw))
	if err != nil || !assignmentWireHead(head, node) || len(sig) != ed25519.SignatureSize || !pairedCustodyLive(ctx) {
		return ErrConflict
	}
	body, err := json.Marshal(head)
	if err != nil || len(body)+len(sig) > coldReplyLimit || !pairedCustodyLive(ctx) {
		return ErrConflict
	}
	wire := append(bytes.Clone(sig), body...)
	if n, err := stream.Write(wire); err != nil || n != len(wire) || !pairedCustodyLive(ctx) {
		return ErrConflict
	}
	return nil
}

// The custodian must hold the current pin until the exchange completes.
// The authority still compares the signed position with its retained scope.
func fetchAssignmentWitness(ctx context.Context, conn net.Conn, node string, nonce, key [32]byte) (teardownAssignmentAnchor, []byte, error) {
	var zero, head teardownAssignmentAnchor
	if conn == nil || conn == (*net.UnixConn)(nil) {
		return zero, nil, ErrConflict
	}
	defer conn.Close()
	if ctx == nil || !reviewIdentity.MatchString(node) || nonce == [32]byte{} || key == [32]byte{} {
		return zero, nil, ErrConflict
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	stream, stop, err := coldStreamDeadline(ctx, conn)
	if err != nil {
		return zero, nil, ErrConflict
	}
	defer stop()
	request := append(nonce[:], node...)
	if n, err := stream.Write(request); err != nil || n != len(request) || stream.CloseWrite() != nil {
		return zero, nil, ErrConflict
	}
	raw, err := io.ReadAll(io.LimitReader(stream, coldReplyLimit+1))
	if err != nil || len(raw) <= ed25519.SignatureSize || len(raw) > coldReplyLimit || !pairedCustodyLive(ctx) {
		return zero, nil, ErrConflict
	}
	sig, body := raw[:ed25519.SignatureSize], raw[ed25519.SignatureSize:]
	if json.Unmarshal(body, &head) != nil || !assignmentWireHead(head, node) {
		return zero, nil, ErrConflict
	}
	canonical, err := json.Marshal(head)
	msg := append([]byte(assignmentHeadDomain), nonce[:]...)
	if err != nil || !bytes.Equal(body, canonical) || !ed25519.Verify(key[:], append(msg, body...), sig) || !pairedCustodyLive(ctx) {
		return zero, nil, ErrConflict
	}
	return head, sig, nil
}

// The operator supplies one fresh stream per challenge and waits for the
// peer and any held custody checks before returning. A valid wire response
// alone cannot release a result after a failed custody check.
type assignmentExchange func(context.Context, func(net.Conn) error) error

func streamAssignmentAuthority(retained teardownAssignmentAnchor, key [32]byte, exchange assignmentExchange) teardownAssignmentAuthority {
	return teardownAssignmentAuthority{Retained: retained, Witness: bytes.Clone(key[:]), Fetch: func(ctx context.Context, node string, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
		var zero, head teardownAssignmentAnchor
		var sig []byte
		if exchange == nil || ctx == nil || assignmentReviewExpired(ctx) || node != retained.NodeID || nonce == [32]byte{} || key == [32]byte{} {
			return zero, nil, ErrConflict
		}
		step, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		called, valid := false, false
		err := exchange(step, func(conn net.Conn) error {
			if called {
				valid = false
				if conn != nil && conn != (*net.UnixConn)(nil) {
					conn.Close()
				}
				return ErrConflict
			}
			called = true
			var err error
			head, sig, err = fetchAssignmentWitness(step, conn, node, nonce, key)
			valid = err == nil
			return err
		})
		if err != nil || !valid || assignmentReviewExpired(step) {
			return zero, nil, ErrConflict
		}
		return head, sig, nil
	}}
}
