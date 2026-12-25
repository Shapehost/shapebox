package httpapi

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/previewgateway"
	"github.com/shapehost/shapebox/internal/previeworigin"
	"github.com/shapehost/shapebox/internal/previewrelay"
)

// CustomerPublication owns one dedicated TLS listener and its relay.
// The dashboard has a separate lifetime and must never serve on this socket.
type CustomerPublication struct {
	ctx         context.Context
	cancel      context.CancelFunc
	server      *http.Server
	listener    net.Listener
	monitorDone chan struct{}
}

// PrepareCustomerPreview consumes raw and clears the supplied private key
// even on failure. Call before serving the dashboard, with an independently
// loaded assignment and the actual dashboard certificate chain.
func PrepareCustomerPreview(parent context.Context, dashboard http.Handler, raw net.Listener, policy previeworigin.Policy, binding *machines.CustomerPreview, material previeworigin.CustomerCertificates, limits config.PreviewLimits) (*CustomerPublication, error) {
	defer clear(material.KeyPEM)
	if raw == nil {
		return nil, errors.New("customer preview listener required")
	}
	h, ok := dashboard.(*Handler)
	if !ok || h == nil || !h.secure || h.origin != policy.DashboardOrigin() || h.previewBroker != nil ||
		parent == nil || parent.Err() != nil || binding == nil || !binding.UsesStore(h.machines) ||
		!binding.MatchesPolicy(policy) || h.shares.Validate() != nil || !time.Now().Before(material.End) {
		raw.Close()
		return nil, errors.New("invalid customer preview startup")
	}
	window, stopWindow := context.WithDeadline(parent, material.End)
	ctx, retire := context.WithCancelCause(window)
	cancel := func() {
		retire(nil)
		stopWindow()
	}
	broker := previewrelay.NewShared(ctx, h.shares)
	gateway, err := previewgateway.NewCustomer(ctx, policy, binding, broker, h.shares, limits)
	if err != nil {
		cancel()
		raw.Close()
		return nil, err
	}
	listener, err := gateway.CustomerListener(ctx, raw, material)
	if err != nil {
		cancel()
		raw.Close()
		return nil, err
	}
	if err := EnableCustomerPreviewRelay(h, broker, ctx, &policy, binding); err != nil {
		cancel()
		listener.Close()
		return nil, err
	}
	server := &http.Server{Handler: gateway, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 30 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16384,
		BaseContext: func(net.Listener) context.Context { return ctx }}
	p := &CustomerPublication{ctx: ctx, cancel: cancel, server: server, listener: listener, monitorDone: make(chan struct{})}
	go p.monitor(binding.PublicationCurrent, retire)
	return p, nil
}

// An individual refusal can be a busy project lock. Admission still fails
// immediately. Retire the entire publication on sustained loss of approval.
func (p *CustomerPublication) monitor(current func(context.Context) bool, retire context.CancelCauseFunc) {
	defer close(p.monitorDone)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	misses := 0
	for {
		select {
		case <-p.ctx.Done():
			return
		case <-tick.C:
			// A slow check can leave both the timer and cancellation ready.
			if p.ctx.Err() != nil {
				return
			}
			if current(p.ctx) {
				misses = 0
				continue
			}
			misses++
			if misses == 3 {
				retire(errApprovalLost)
				return
			}
		}
	}
}

var errApprovalLost = errors.New("customer publication approval lost")

// ApprovalLost distinguishes sustained verification loss from normal shutdown.
func (p *CustomerPublication) ApprovalLost() bool {
	return context.Cause(p.ctx) == errApprovalLost
}

// Serve runs once. Expected expiry or cancellation stops only this publication.
func (p *CustomerPublication) Serve() error {
	defer p.Close()
	err := p.server.Serve(p.listener)
	// The listener and relay can reach the same deadline in either order.
	end, _ := p.ctx.Deadline()
	if errors.Is(err, net.ErrClosed) && (p.ctx.Err() != nil || !time.Now().Before(end)) {
		return nil
	}
	return err
}

func (p *CustomerPublication) Close() error {
	p.cancel()
	err := p.listener.Close()
	<-p.monitorDone
	return err
}
