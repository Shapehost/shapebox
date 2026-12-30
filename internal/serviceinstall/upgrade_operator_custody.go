//go:build linux || darwin

package serviceinstall

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// OperatorPinClient opens a fresh mutually authenticated custodian connection
// for every publication and every read. Pin the custodian independently of
// the installer and provision the node and plan from the operator review.
type OperatorPinClient struct {
	Node, Plan string
	Open       func(context.Context) (*upgradegrant.CustodyStream, error)
}

// Archive binds both callbacks to the same review. The caller retains the
// local directory descriptor for the lifetime of the archive.
func (c OperatorPinClient) Archive(dir *os.File) OperatorConfirmationArchive {
	return OperatorConfirmationArchive{Directory: dir, Node: c.Node, Plan: c.Plan, Publish: c.Publish, Current: c.Current}
}

// WitnessPinClient authenticates the observer to its own custodian endpoint.
// Provision Open independently of the operator confirmation channel.
type WitnessPinClient OperatorPinClient

func (c WitnessPinClient) archive(dir *os.File) rollbackWitnessArchive {
	return rollbackWitnessArchive{dir: dir, node: c.Node, plan: c.Plan, publish: c.Publish, current: c.Current}
}

func (c WitnessPinClient) Publish(ctx context.Context, digest string) error {
	_, err := OperatorPinClient(c).exchange(ctx, witnessPin, true, digest)
	return err
}

func (c WitnessPinClient) Current(ctx context.Context) (string, error) {
	return OperatorPinClient(c).exchange(ctx, witnessPin, false, "")
}

// IntentPinClient binds the supervisor's reservation to a dedicated
// custodian. Provision a separate read-only identity for recovery.
type IntentPinClient OperatorPinClient

func (c IntentPinClient) Publish(ctx context.Context, digest string) error {
	_, err := OperatorPinClient(c).exchange(ctx, intentPin, true, digest)
	return err
}

func (c IntentPinClient) Current(ctx context.Context) (string, error) {
	return OperatorPinClient(c).exchange(ctx, intentPin, false, "")
}

func (role pinRole) operation(publish bool) string {
	if publish {
		return string(role) + "publish"
	}
	return string(role) + "current"
}

type operatorPinRequest struct {
	Version                              int
	Node, Plan, Nonce, Operation, Digest string
}

type operatorPinReply struct {
	Version               int
	RequestSHA256, Digest string
}

func (q operatorPinRequest) valid(role pinRole) bool {
	return role.valid() && q.Version == 1 && upgradeID.MatchString(q.Node) && validHash(q.Plan) && upgradeID.MatchString(q.Nonce) &&
		((q.Operation == role.operation(true) && validHash(q.Digest)) || (q.Operation == role.operation(false) && q.Digest == ""))
}

func (c OperatorPinClient) Publish(ctx context.Context, digest string) error {
	_, err := c.exchange(ctx, confirmationPin, true, digest)
	return err
}

func (c OperatorPinClient) Current(ctx context.Context) (string, error) {
	return c.exchange(ctx, confirmationPin, false, "")
}

func (c OperatorPinClient) exchange(ctx context.Context, role pinRole, publish bool, digest string) (string, error) {
	if upgradeReviewExpired(ctx) || c.Open == nil {
		return "", ErrRecoveryRequired
	}
	var nonce [16]byte
	rand.Read(nonce[:])
	q := operatorPinRequest{1, c.Node, c.Plan, hex.EncodeToString(nonce[:]), role.operation(publish), digest}
	if !q.valid(role) {
		return "", ErrRecoveryRequired
	}
	raw, err := json.Marshal(q)
	if err != nil {
		return "", ErrRecoveryRequired
	}
	step, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	stream, err := c.Open(step)
	if stream != nil {
		defer stream.Close()
	}
	if err != nil || stream == nil || upgradeReviewExpired(step) || stream.Write(step, raw) != nil {
		return "", ErrRecoveryRequired
	}
	reply, err := stream.Read(step)
	var r operatorPinReply
	if err != nil || !canonicalUpgradeRecord(string(reply), &r) || r.Version != 1 || r.RequestSHA256 != hash(raw) ||
		!validHash(r.Digest) || publish && r.Digest != digest || upgradeReviewExpired(step) {
		return "", ErrRecoveryRequired
	}
	return r.Digest, nil
}

// ServeOperatorPin handles one request on a dedicated custodian host. The
// supervisor sets the scope and access mode from its own reviewed attempt
// and authenticated peer. Never choose a directory or grant publication
// authority from the request. A lost acknowledgement must not cause a retry.
func ServeOperatorPin(ctx context.Context, stream *upgradegrant.CustodyStream, dir *os.File, node, plan string, allowPublish bool) error {
	return serveScopedPin(ctx, stream, dir, node, plan, allowPublish, confirmationPin)
}

// ServeWitnessPin accepts only health digest operations on an independently
// authenticated observer connection. The supervisor selects the record role.
func ServeWitnessPin(ctx context.Context, stream *upgradegrant.CustodyStream, dir *os.File, node, plan string, allowPublish bool) error {
	return serveScopedPin(ctx, stream, dir, node, plan, allowPublish, witnessPin)
}

// ServeIntentPin handles one reservation commitment on a stream with an
// independently authenticated supervisor or read-only recovery peer.
func ServeIntentPin(ctx context.Context, stream *upgradegrant.CustodyStream, dir *os.File, node, plan string, allowPublish bool) error {
	return serveScopedPin(ctx, stream, dir, node, plan, allowPublish, intentPin)
}

func serveScopedPin(ctx context.Context, stream *upgradegrant.CustodyStream, dir *os.File, node, plan string, allowPublish bool, role pinRole) error {
	if stream == nil {
		return ErrRecoveryRequired
	}
	defer stream.Close()
	if upgradeReviewExpired(ctx) || dir == nil || !upgradeID.MatchString(node) || !validHash(plan) {
		return ErrRecoveryRequired
	}
	step, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	raw, err := stream.Read(step)
	var q operatorPinRequest
	if err != nil || !canonicalUpgradeRecord(string(raw), &q) || !q.valid(role) || q.Node != node || q.Plan != plan || upgradeReviewExpired(step) {
		return ErrRecoveryRequired
	}
	s := operatorPinStore{role: role, dir: dir, node: node, plan: plan, syncFile: (*os.File).Sync}
	if q.Operation == role.operation(true) && (!allowPublish || s.publish(step, q.Digest) != nil) {
		return ErrRecoveryRequired
	}
	digest, err := s.current(step)
	if err != nil || !validHash(digest) || q.Operation == role.operation(true) && digest != q.Digest {
		return ErrRecoveryRequired
	}
	out, err := json.Marshal(operatorPinReply{1, hash(raw), digest})
	if err != nil || upgradeReviewExpired(step) || stream.Write(step, out) != nil || upgradeReviewExpired(step) {
		return ErrRecoveryRequired
	}
	return nil
}
