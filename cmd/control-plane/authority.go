package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/cprecovery"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/metrics"
	"github.com/shapehost/shapebox/internal/nodepki"
)

// Authority expiry (OPS-05 K0, docs/design/authority-key-rotation.md §1.1).
// shapebox node-ca-init makes the node CA valid 3 years (1 before OPS-05 K3), and the issuer refuses
// every node certificate once the CA cannot cover a whole one-hour leaf. From
// then on enrollment, rotation and expired-certificate recovery fail and every
// node drops off within an hour. There is no rotation yet, so these gauges and
// the startup warning are the only notice an operator gets.
const (
	// nodeCAWarnRemaining is the startup-warning threshold; the alert rules
	// use the same 60 days (ShapeboxNodeCAExpiring).
	nodeCAWarnRemaining = 60 * 24 * time.Hour
	// authorityIDPrefix hex characters of a public SHA-256 identify the
	// loaded material without exposing it.
	authorityIDPrefix = 12
)

// authorityKinds is the closed label set of shapebox_authority_key_info.
var authorityKinds = []string{"node_ca", "execution_signing"}

// authorityState is the authority material the control plane loaded. Only
// public values are kept: no key bytes.
type authorityState struct {
	nodeCA      *nodepki.Issuer
	rotationDue bool
	// nodeCAHash is the hex SHA-256 of the CA PEM file, the value nodes pin
	// as node_ca_sha256 in identity.json.
	nodeCAHash string
	// executionKeyID is the hex SHA-256 of the execution public key, the
	// key_id every grant carries.
	executionKeyID string
}

func newAuthorityState(issuer *nodepki.Issuer, caPEM []byte, executionKeyID string, restored *cprecovery.Receipt) authorityState {
	s := authorityState{nodeCA: issuer, executionKeyID: executionKeyID}
	// restoredAuthority has already verified the loaded keys. Do not retain
	// the receipt or infer completion from an individual rotation phase.
	s.rotationDue = restored != nil && restored.Mode == cprecovery.ModeTakeover && (issuer != nil || executionKeyID != "")
	if issuer != nil {
		sum := sha256.Sum256(caPEM)
		s.nodeCAHash = hex.EncodeToString(sum[:])
	}
	return s
}

func idPrefix(id string) string {
	if len(id) > authorityIDPrefix {
		return id[:authorityIDPrefix]
	}
	return id
}

// authorityMetrics reads the loaded material at scrape time, so remaining
// validity and the cover rule follow the clock without a refresh loop.
type authorityMetrics struct {
	state atomic.Pointer[authorityState]
	now   func() time.Time
	info  *metrics.GaugeVec
	// rotation is shapebox_node_ca_rotation_phase (OPS-05 K2b).
	rotation *metrics.GaugeVec
}

func registerAuthorityMetrics(r *metrics.Registry, now func() time.Time) (*authorityMetrics, error) {
	a := &authorityMetrics{now: now}
	nodeCA := func(f func(*nodepki.Issuer, time.Time) float64) func() float64 {
		return func() float64 {
			s := a.state.Load()
			if s == nil || s.nodeCA == nil {
				return math.NaN()
			}
			return f(s.nodeCA, a.now())
		}
	}
	// Gauge functions report NaN when no node CA is configured (or before
	// the material is loaded), which never compares below a threshold.
	if err := r.NewGaugeFunc("shapebox_node_ca_not_after_timestamp_seconds", "Unix time at which the loaded node CA certificate expires; NaN when no node CA is configured.", nodeCA(func(i *nodepki.Issuer, _ time.Time) float64 {
		return float64(i.NotAfter().Unix())
	})); err != nil {
		return nil, err
	}
	if err := r.NewGaugeFunc("shapebox_node_ca_remaining_seconds", "Seconds until the loaded node CA certificate expires, negative once expired; NaN when no node CA is configured. Node certificate issuance stops one node-certificate lifetime (1 h) before 0.", nodeCA(func(i *nodepki.Issuer, now time.Time) float64 {
		return i.NotAfter().Sub(now).Seconds()
	})); err != nil {
		return nil, err
	}
	if err := r.NewGaugeFunc("shapebox_node_ca_can_issue_node_certificate", "1 when the loaded node CA can cover a full node certificate lifetime issued now (the issuer's rule), else 0; NaN when no node CA is configured. At 0 enrollment, rotation and certificate recovery fail.", nodeCA(func(i *nodepki.Issuer, now time.Time) float64 {
		if i.CanCover(now) {
			return 1
		}
		return 0
	})); err != nil {
		return nil, err
	}
	if err := r.NewGaugeFunc("shapebox_authority_rotation_due", "1 when a takeover retained a node CA or execution signing key, 0 otherwise. NaN before startup validation.", func() float64 {
		state := a.state.Load()
		if state == nil {
			return math.NaN()
		}
		if state.rotationDue {
			return 1
		}
		return 0
	}); err != nil {
		return nil, err
	}
	var err error
	if a.info, err = r.NewGauge(metrics.Opts{Name: "shapebox_authority_key_info", Help: "1 for each loaded authority (node_ca, execution_signing), labeled with the first 12 hex characters of its public SHA-256 (node CA PEM file hash as nodes pin it; execution key_id). The execution signing key has no expiry.", Labels: []string{"authority", "sha256_prefix"}, MaxSeries: len(authorityKinds)}); err != nil {
		return nil, err
	}
	if a.rotation, err = r.NewGauge(metrics.Opts{Name: "shapebox_node_ca_rotation_phase", Help: "1 for the current node CA rotation phase (steady, staged, cut_over) and 0 for the others; no series when no node CA is configured. Read at startup and after every rotation command or status read (OPS-05 K2b).", Labels: []string{"phase"}, MaxSeries: len(enrollment.NodeCAPhases)}); err != nil {
		return nil, err
	}
	return a, nil
}

// setRotationPhase sets the rotation-stage gauge to phase. An unknown phase
// sets every series to 0.
func (a *authorityMetrics) setRotationPhase(phase string) {
	samples := make([]metrics.Sample, 0, len(enrollment.NodeCAPhases))
	for _, p := range enrollment.NodeCAPhases {
		v := 0.0
		if p == phase {
			v = 1
		}
		samples = append(samples, metrics.Sample{Labels: []string{p}, Value: v})
	}
	a.rotation.Replace(samples)
}

// set replaces the loaded material and its info series. It runs at startup;
// authority material has no in-process reload, so a changed CA or key takes
// effect (and is measured) on the next start.
func (a *authorityMetrics) set(s authorityState) {
	state := s
	a.state.Store(&state)
	var info []metrics.Sample
	if s.nodeCA != nil {
		info = append(info, metrics.Sample{Labels: []string{"node_ca", idPrefix(s.nodeCAHash)}, Value: 1})
	}
	if s.executionKeyID != "" {
		info = append(info, metrics.Sample{Labels: []string{"execution_signing", idPrefix(s.executionKeyID)}, Value: 1})
	}
	a.info.Replace(info)
}

// Report takeover and expiry independently, without key material.
func authorityWarnings(s authorityState, now time.Time) []string {
	var out []string
	if s.rotationDue {
		out = append(out, "Warning: takeover retained authority keys. Keep the source fenced and plan rotation. See docs/runbooks/alerts.md#shapeboxauthorityrotationdue")
	}
	if s.nodeCA == nil {
		return out
	}
	notAfter := s.nodeCA.NotAfter().UTC().Format(time.RFC3339)
	remaining := s.nodeCA.NotAfter().Sub(now)
	if !s.nodeCA.CanCover(now) {
		out = append(out, fmt.Sprintf("Warning: node CA %s cannot cover a node certificate (valid %s to %s): enrollment, certificate rotation and recovery fail and nodes drop off as their certificates expire; see docs/runbooks/alerts.md#shapeboxnodecacannotissue", idPrefix(s.nodeCAHash), s.nodeCA.NotBefore().UTC().Format(time.RFC3339), notAfter))
	} else if remaining < nodeCAWarnRemaining {
		out = append(out, fmt.Sprintf("Warning: node CA %s expires in %d days (not after %s); node certificate issuance stops one hour before; see docs/runbooks/alerts.md#shapeboxnodecaexpiring", idPrefix(s.nodeCAHash), int(remaining/(24*time.Hour)), notAfter))
	}
	return out
}

// reportAuthority logs the startup warnings for the loaded material and, when
// metrics are enabled, exports it. The warnings do not depend on metrics.
func reportAuthority(w io.Writer, m *controlPlaneMetrics, s authorityState, now time.Time) {
	for _, line := range authorityWarnings(s, now) {
		fmt.Fprintln(w, line)
	}
	if m != nil {
		m.authority.set(s)
	}
}
