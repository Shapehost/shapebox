package hostruntime

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"sync"
	"time"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
)

const RebootReadyLifetime = 30 * time.Second

type RebootPreparation struct {
	Version                 int       `json:"version"`
	Nonce                   string    `json:"nonce"`
	OperationID             string    `json:"operation_id"`
	CommandSHA256           string    `json:"command_sha256"`
	GraphSHA256             string    `json:"graph_sha256"`
	CurrentGenerationSHA256 string    `json:"current_generation_sha256"`
	ReadyAt                 time.Time `json:"ready_at"`
	ExpiresAt               time.Time `json:"expires_at"`
}

func (r RebootPreparation) ValidFor(c RebootRetirementCommand, g RecoveryGraph) bool {
	return r.Version == 1 && operationPattern.MatchString(r.Nonce) && c.ValidFor(g) && r.OperationID == c.OperationID && r.CommandSHA256 == c.SHA256For(g) && r.GraphSHA256 == g.SHA256() && r.CurrentGenerationSHA256 == c.Registration.CurrentGenerationSHA256 && checkpointTime(r.ReadyAt) && checkpointTime(r.ExpiresAt) && !r.ReadyAt.Before(c.IssuedAt) && r.ExpiresAt.After(r.ReadyAt) && r.ExpiresAt.Sub(r.ReadyAt) <= RebootReadyLifetime && !r.ExpiresAt.After(c.Registration.ExpiresAt)
}
func (r RebootPreparation) SHA256() string { return rebootHash("prepared-retirement", r) }

type RebootPreparedCommit struct {
	Preparation RebootPreparation    `json:"preparation"`
	Grant       executiongrant.Grant `json:"grant"`
}
type rebootPreparationHandoff struct {
	ready func(context.Context, GenerationObservation) (func(GenerationObservation, time.Time) error, error)
}
type rebootPreparedSession struct {
	input       RebootRetirementExecution
	envelope    RebootPreparation
	ready, done chan struct{}
	commit      chan executiongrant.Grant
	cancel      context.CancelFunc
	claimed     bool
	result      RebootRetirementResult
	err         error
}

// RebootPreparationManager owns at most one in-memory inventory and its locks.
// It has no persistent adoption/restart path and cannot produce grants.
type RebootPreparationManager struct {
	mu      sync.Mutex
	ctx     context.Context
	cancel  context.CancelFunc
	policy  RebootRecoveryPolicy
	observe func(context.Context) (GenerationObservation, error)
	active  *rebootPreparedSession
	execute func(context.Context, RebootRecoveryPolicy, RebootRetirementExecution, func(context.Context) (GenerationObservation, error), func(string, string), *rebootPreparationHandoff) (RebootRetirementResult, error)
}

func NewRebootPreparationManager(ctx context.Context, p RebootRecoveryPolicy, observe func(context.Context) (GenerationObservation, error)) *RebootPreparationManager {
	ctx, cancel := context.WithCancel(ctx)
	p.AllowedParents = append([]string(nil), p.AllowedParents...)
	return &RebootPreparationManager{ctx: ctx, cancel: cancel, policy: p, observe: observe, execute: retireRegisteredRootWithPreparation}
}
func (m *RebootPreparationManager) Close() {
	m.cancel()
	m.mu.Lock()
	s := m.active
	m.mu.Unlock()
	if s != nil {
		<-s.done
	}
}
func (m *RebootPreparationManager) Prepare(ctx context.Context, in RebootRetirementExecution) (RebootPreparation, error) {
	var empty RebootPreparation
	// Step 2 gate (design §7): no version 3 preparation, worker or lock.
	if e := RebootRetirementV3Refusal(in.Command, in.Graph); e != nil {
		return empty, e
	}
	if ctx == nil || m.observe == nil || !in.Command.ValidFor(in.Graph) || in.Grant.Payload.Scope != executiongrant.RebootPreparationScope {
		return empty, ErrInvalid
	}
	// Freeze slices supplied by callers before handing ownership to the worker.
	raw, e := json.Marshal(in)
	if e != nil || len(raw) > 2*MaxRebootContractBytes {
		return empty, ErrInvalid
	}
	var frozen RebootRetirementExecution
	if json.Unmarshal(raw, &frozen) != nil {
		return empty, ErrInvalid
	}
	m.mu.Lock()
	if m.ctx.Err() != nil {
		m.mu.Unlock()
		return empty, ErrRecoveryRequired
	}
	if m.active != nil {
		m.mu.Unlock()
		return empty, ErrBusy
	}
	deadline := frozen.Grant.Payload.ExpiresAt
	if frozen.Command.Registration.ExpiresAt.Before(deadline) {
		deadline = frozen.Command.Registration.ExpiresAt
	}
	worker, cancel := context.WithDeadline(m.ctx, deadline)
	s := &rebootPreparedSession{input: frozen, ready: make(chan struct{}), done: make(chan struct{}), commit: make(chan executiongrant.Grant, 1), cancel: cancel}
	m.active = s
	m.mu.Unlock()
	go func() {
		handoff := &rebootPreparationHandoff{ready: func(held context.Context, current GenerationObservation) (func(GenerationObservation, time.Time) error, error) {
			nonce := make([]byte, 16)
			if _, e := rand.Read(nonce); e != nil {
				return nil, e
			}
			now := time.Now().UTC()
			until := now.Add(RebootReadyLifetime)
			if deadline.Before(until) {
				until = deadline
			}
			envelope := RebootPreparation{1, hex.EncodeToString(nonce), frozen.Command.OperationID, frozen.Command.SHA256For(frozen.Graph), frozen.Graph.SHA256(), current.SHA256, now, until}
			if !envelope.ValidFor(frozen.Command, frozen.Graph) {
				return nil, ErrInvalid
			}
			m.mu.Lock()
			s.envelope = envelope
			close(s.ready)
			m.mu.Unlock()
			timer := time.NewTimer(time.Until(until))
			defer timer.Stop()
			select {
			case <-held.Done():
				return nil, held.Err()
			case <-timer.C:
				return nil, ErrRecoveryRequired
			case grant := <-s.commit:
				return func(observed GenerationObservation, at time.Time) error {
					if held.Err() != nil || !at.Before(envelope.ExpiresAt) || grant.Payload.ExpiresAt.After(envelope.ExpiresAt) {
						return ErrRecoveryRequired
					}
					return m.policy.authorizeScope(frozen.Command, frozen.Graph, grant, observed, at, executiongrant.RebootPreparedRetirementScope, envelope.SHA256())
				}, nil
			}
		}}
		s.result, s.err = m.execute(worker, m.policy, frozen, m.observe, nil, handoff)
		cancel()
		m.mu.Lock()
		if m.active == s {
			m.active = nil
		}
		close(s.done)
		m.mu.Unlock()
	}()
	select {
	case <-ctx.Done():
		cancel()
		return empty, ctx.Err()
	case <-s.done:
		return empty, s.err
	case <-s.ready:
		m.mu.Lock()
		envelope := s.envelope
		m.mu.Unlock()
		if worker.Err() != nil {
			return empty, ErrRecoveryRequired
		}
		return envelope, nil
	}
}
func (m *RebootPreparationManager) Commit(ctx context.Context, in RebootPreparedCommit) (RebootRetirementResult, error) {
	var empty RebootRetirementResult
	m.mu.Lock()
	s := m.active
	if s == nil || s.claimed || s.envelope != in.Preparation || !in.Preparation.ValidFor(s.input.Command, s.input.Graph) || !time.Now().Before(in.Preparation.ExpiresAt) {
		m.mu.Unlock()
		return empty, ErrRecoveryRequired
	}
	if in.Grant.Payload.ExpiresAt.After(in.Preparation.ExpiresAt) || executiongrant.VerifyCheckpointFor(m.policy.PublicKey, in.Grant, executiongrant.RebootPreparedRetirementScope, in.Preparation.SHA256(), m.policy.NodeID, in.Preparation.CurrentGenerationSHA256, in.Preparation.OperationID, time.Now().UTC()) != nil {
		m.mu.Unlock()
		return empty, ErrInvalid
	}
	s.claimed = true
	s.commit <- in.Grant
	m.mu.Unlock()
	select {
	case <-ctx.Done():
		s.cancel()
		return empty, ctx.Err()
	case <-s.done:
		return s.result, s.err
	}
}
