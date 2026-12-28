//go:build linux || darwin

package userclient

import (
	"context"
	"os"
	"reflect"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// UpgradeEndpoint shares the pinned transport used by the installer witness.
type UpgradeEndpoint = serviceinstall.UpgradeEndpoint

// UpgradeOperatorConfig belongs to one startup. Only rollback needs the
// private archive, custodian connection and independent invocation observer.
// Provide either a pinned Observer endpoint or a trusted local Observe
// function for rollback. There is no fallback between the two.
type UpgradeOperatorConfig struct {
	// Supply both for an integrated rollback witness. The caller owns
	// the prebound listener until return. Use a distinct read-only peer.
	Confirmation                   *serviceinstall.UpgradeListener
	ConfirmationCustody            UpgradeEndpoint
	Installer, Custodian, Observer UpgradeEndpoint
	Archive                        *os.File
	Observe                        func(context.Context) (string, error)
}

// RunUpgradeOperator serves a single independently reviewed startup from
// the operator host. Keep exclusive use of the client and the archive
// descriptor until return. A lost reply must not be retried.
func (c *Client) RunUpgradeOperator(ctx context.Context, reviewed upgradegrant.CoordinationRegistration, cfg UpgradeOperatorConfig) error {
	if c == nil || ctx == nil || ctx.Err() != nil || !reviewed.Valid() || c.authenticated() != nil {
		return errCoordinator
	}
	var enrolled [32]byte
	var intent, expires time.Time
	remote := !reflect.ValueOf(cfg.Observer).IsZero()
	if reviewed.Forward != nil {
		if remote || cfg.Observe != nil || cfg.Archive != nil || !reflect.ValueOf(cfg.Custodian).IsZero() {
			return errCoordinator
		}
		r := *reviewed.Forward
		reviewed.Forward = &r
		enrolled, intent, expires = r.Certificate, r.Intent, r.Expires
	} else {
		if remote == (cfg.Observe != nil) || cfg.Archive == nil {
			return errCoordinator
		}
		r := *reviewed.Rollback
		reviewed.Rollback = &r
		enrolled, intent, expires = r.Certificate, r.RollbackIntent, r.Expires
	}
	pins := map[[32]byte]bool{enrolled: true}
	if cfg.Installer.Prepare(pins) != nil || reviewed.Rollback != nil && cfg.Custodian.Prepare(pins) != nil || remote && cfg.Observer.Prepare(pins) != nil {
		return errCoordinator
	}
	var confirmation serviceinstall.UpgradeListener
	hasReader := !reflect.ValueOf(cfg.ConfirmationCustody).IsZero()
	if (cfg.Confirmation != nil) != hasReader {
		return errCoordinator
	}
	if cfg.Confirmation != nil {
		if reviewed.Rollback == nil || cfg.ConfirmationCustody.Prepare(pins) != nil {
			return errCoordinator
		}
		var err error
		confirmation, err = cfg.Confirmation.PrepareConfirmation(pins)
		if err != nil || confirmation.Listener.Addr().String() == cfg.Installer.Address {
			return errCoordinator
		}
	}
	window, review, done, err := c.operatorReview(ctx, intent, expires)
	if err != nil {
		return errCoordinator
	}
	defer done()
	start, cancel := context.WithDeadline(ctx, window.until)
	defer cancel()
	var retain func(context.Context, upgradegrant.RollbackHeartbeatConfirmation) error
	if r := reviewed.Rollback; r != nil {
		if remote {
			cfg.Observe = func(step context.Context) (string, error) {
				conn, err := cfg.Observer.Dial(step, upgradegrant.ObservationALPN)
				if err != nil {
					return "", errCoordinator
				}
				return upgradegrant.ReadObservation(step, conn, cfg.Observer.Peer, *r)
			}
		}
		client := serviceinstall.OperatorPinClient{Node: r.Node, Plan: r.Binding.PlanSHA256, Open: cfg.Custodian.OpenCustody}
		retain, err = client.PrepareRetention(start, cfg.Archive, *r)
		if err != nil {
			return errCoordinator
		}
	}
	// Do not arm the installer unless the independent observer is ready
	// for this exact registration within the original administrator review.
	if remote {
		conn, err := cfg.Observer.Dial(review, upgradegrant.ObservationReadyALPN)
		if err != nil || upgradegrant.CheckObservationReady(review, conn, cfg.Observer.Peer, *reviewed.Rollback) != nil || !window.admin(review) {
			return errCoordinator
		}
	}
	conn, err := cfg.Installer.Dial(review, upgradegrant.OperatorALPN)
	if err != nil {
		return errCoordinator
	}
	// Bound the initial handshake by the review deadline. Once established,
	// the stream stays live through the original startup window.
	if conn.HandshakeContext(review) != nil {
		conn.NetConn().Close()
		return errCoordinator
	}
	stream, err := upgradegrant.OpenOperatorStream(start, conn, cfg.Installer.Peer)
	if err != nil {
		return errCoordinator
	}
	if review.Err() != nil || c.session != window.session || c.cfg.Origin != window.session.Origin {
		stream.Close()
		return errCoordinator
	}
	if err := c.ServeUpgradeOperator(start, stream, reviewed, cfg.Observe, retain); err != nil {
		return errCoordinator
	}
	if cfg.Confirmation == nil {
		return nil
	}
	// The installer stream is closed. Reopen the committed evidence through
	// a separate read-only identity without using the writer's reply.
	r := *reviewed.Rollback
	reader := serviceinstall.OperatorPinClient{Node: r.Node, Plan: r.Binding.PlanSHA256, Open: cfg.ConfirmationCustody.OpenCustody}
	archive := serviceinstall.OperatorConfirmationArchive{Directory: cfg.Archive, Node: r.Node, Plan: r.Binding.PlanSHA256, Current: reader.Current}
	if !window.admin(start) || confirmation.ServeConfirmation(start, r, archive) != nil || start.Err() != nil {
		return errCoordinator
	}
	return nil
}
