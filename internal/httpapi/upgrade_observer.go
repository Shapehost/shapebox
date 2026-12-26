package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
)

// StartUpgradeObserver owns one inherited stream from the trusted process
// supervisor. Call before serving. Stop also waits for pending database
// work and the disconnect reader. There is no reconnect or replay path.
func StartUpgradeObserver(parent context.Context, handler http.Handler, conn *net.UnixConn) (func(), error) {
	if conn == nil || parent == nil || parent.Err() != nil {
		return nil, errUpgradeReviewUnavailable
	}
	offer, err := EnableUpgradeHeartbeatReviews(handler)
	if err != nil {
		return nil, err
	}
	h := handler.(*Handler)
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer cancel()
		defer conn.Close()
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		defer stop()
		serveUpgradeObserver(ctx, conn, func(live context.Context, o machines.UpgradeObservation) error {
			r, err := h.machines.ReviewUpgradeHeartbeatLogin(live, o.Actor, o.LoginEvent, h.policy.MaxAuthAge(), o.Evidence)
			if err != nil {
				return err
			}
			return offer(r)
		})
	}()
	return func() { cancel(); <-done }, nil
}

// Wait for the first byte while the administrator logs in. Once a frame
// starts, even a stalled supervisor gets at most the short review window.
func serveUpgradeObserver(ctx context.Context, c *net.UnixConn, offer func(context.Context, machines.UpgradeObservation) error) {
	var size [4]byte
	if _, err := io.ReadFull(c, size[:1]); err != nil {
		return
	}
	if c.SetDeadline(time.Now().Add(30*time.Second)) != nil {
		return
	}
	if _, err := io.ReadFull(c, size[1:]); err != nil {
		return
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 || n > machines.UpgradeObservationLimit {
		return
	}
	raw := make([]byte, n)
	if _, err := io.ReadFull(c, raw); err != nil {
		return
	}
	o, err := machines.ParseUpgradeObservation(raw)
	if err != nil || c.SetDeadline(o.Evidence.ReviewUntil) != nil {
		return
	}
	// Require an interactive peer before offering the review. The inherited
	// descriptor establishes trust. This challenge only checks continuity.
	var nonce, echo [32]byte
	rand.Read(nonce[:])
	if _, err = c.Write(nonce[:]); err != nil {
		return
	}
	if _, err = io.ReadFull(c, echo[:]); err != nil || echo != nonce {
		return
	}
	if c.SetReadDeadline(o.ObserveUntil) != nil {
		return
	}
	live, cancel := context.WithDeadline(ctx, o.ObserveUntil)
	defer cancel()
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		var extra [1]byte
		c.Read(extra[:]) // Any byte, EOF or error invalidates the observation.
		cancel()
	}()
	defer func() { c.Close(); <-readDone }()
	if offer(live, o) != nil || live.Err() != nil || !time.Now().Before(o.Evidence.ReviewUntil) {
		return
	}
	digest := sha256.Sum256(raw)
	if _, err = c.Write(digest[:]); err != nil {
		return
	}
	<-live.Done()
}

// SendUpgradeObservation sends one independent measurement and verifies
// the receipt for those exact bytes. Keep the stream open and continuously
// supervised through confirmation. Close it immediately on any loss of
// observation. The acknowledgement alone never authorizes an installation.
func SendUpgradeObservation(ctx context.Context, c *net.UnixConn, o machines.UpgradeObservation) error {
	if c == nil {
		return errUpgradeReviewUnavailable
	}
	ok := false
	defer func() {
		if !ok {
			c.Close()
		}
	}()
	if ctx == nil || ctx.Err() != nil {
		return errUpgradeReviewUnavailable
	}
	raw, err := o.MarshalPacket()
	if err != nil || c.SetDeadline(o.Evidence.ReviewUntil) != nil {
		return errUpgradeReviewUnavailable
	}
	// Keep cancellation wired after the receipt. The supervisor may
	// lose its independent measurement while a poll is in flight.
	window, cancel := context.WithDeadline(ctx, o.ObserveUntil)
	context.AfterFunc(window, func() { c.Close() })
	defer func() {
		if !ok {
			cancel()
		}
	}()
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(raw)))
	if _, err = c.Write(size[:]); err != nil {
		return errUpgradeReviewUnavailable
	}
	if _, err = c.Write(raw); err != nil {
		return errUpgradeReviewUnavailable
	}
	var nonce, receipt [32]byte
	if _, err = io.ReadFull(c, nonce[:]); err != nil {
		return errUpgradeReviewUnavailable
	}
	if _, err = c.Write(nonce[:]); err != nil {
		return errUpgradeReviewUnavailable
	}
	if _, err = io.ReadFull(c, receipt[:]); err != nil || receipt != sha256.Sum256(raw) || window.Err() != nil || !time.Now().Before(o.Evidence.ReviewUntil) || c.SetDeadline(o.ObserveUntil) != nil {
		return errUpgradeReviewUnavailable
	}
	ok = true
	return nil
}
