package nodeclient

import (
	"context"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

type damageRecoveryHelper func(context.Context, string, string, hostruntime.CheckpointDamageRecoveryCommand,
	func(context.Context, string, string, string) (executiongrant.Grant, error)) (hostruntime.CheckpointDamageRecoveryResult, error)

type damageInventory struct {
	records        map[string]hostruntime.CheckpointDamageRecoveryResult
	bytes, entries int
}

// Check both journals using the same pinned reads as the actual writes.
// Include staged files and allow for their final links. Reserve accepted
// space for every queued startup still awaiting a control-plane receipt.
func (c *Client) damageInventoryLocked(journal string) (damageInventory, error) {
	dir, err := c.ensureCommandJournal(journal)
	if err != nil {
		return damageInventory{}, err
	}
	defer dir.Close()
	records, total, count, err := c.damageStartupsAt(dir, journal)
	return damageInventory{records, total, count}, err
}

func damageStartupRoom(q hostruntime.DamageStartupRef, node string, out, accepted damageInventory) (bool, error) {
	seen := false
	for _, inventory := range []damageInventory{out, accepted} {
		if r, ok := inventory.records[q.OperationID]; ok {
			if !q.Matches(r, node) {
				return false, errors.New("conflicting startup command")
			}
			seen = true
		}
	}
	for id, r := range out.records {
		if prior, ok := accepted.records[id]; ok {
			if prior.SHA256() != r.SHA256() {
				return false, errors.New("conflicting startup results")
			}
			continue
		}
		accepted.entries++
		accepted.bytes += hostruntime.CheckpointPrelaunchMaxBytes
	}
	if seen {
		return false, nil
	}
	for _, inventory := range []damageInventory{out, accepted} {
		if inventory.entries+2 > 1024 || inventory.bytes+2*hostruntime.CheckpointPrelaunchMaxBytes > damageStartupLimit {
			return false, errors.New("recovery startup retention required")
		}
	}
	return true, nil
}

// Never wait behind a shutdown while the helper holds an owner lock.
func (c *Client) allowDamageDispatch(ctx context.Context, node string, q hostruntime.DamageStartupRef) (bool, error) {
	if !c.lifecycleMu.TryLock() {
		return false, nil
	}
	defer c.lifecycleMu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if c.lock == nil || node == "" || node != c.nodeID() {
		return false, errors.New("changed recovery identity")
	}
	if len(c.damageStopQueue) != 0 {
		return false, nil
	}
	out, err := c.damageInventoryLocked(damageStartupOutbox)
	if err != nil {
		return false, err
	}
	accepted, err := c.damageInventoryLocked(damageStartupJournal)
	if err != nil {
		return false, err
	}
	return damageStartupRoom(q, node, out, accepted)
}

// Process at most one command. Scheduling must remain independent of
// the stop and historical evidence worker. A missing reply is recovered
// through the helper's verified lookup, never an ordinary start.
func (c *Client) dispatchDamageRecovery(ctx context.Context, helper damageRecoveryHelper) error {
	if !c.damageRecoveryMu.TryLock() {
		return nil
	}
	defer c.damageRecoveryMu.Unlock()
	if !c.lifecycleMu.TryLock() {
		return nil
	}
	manage, socket, node := c.runtimeDamageStartup, c.cfg.HelperSocket, c.nodeID()
	stopped := len(c.damageStopQueue) != 0
	c.lifecycleMu.Unlock()
	if stopped || helper == nil || manage == nil || socket == "" {
		return nil
	}
	if c.lock == nil || node == "" {
		return errors.New("missing recovery identity")
	}
	poll, cancel := context.WithTimeout(ctx, 10*time.Second)
	after, cmd, err := c.nextDamageRecovery(poll, c.damageRecoveryCursor)
	cancel()
	c.damageRecoveryCursor = after
	if err != nil || cmd == nil {
		return err
	}
	if !cmd.FitsDamageJournal() {
		return hostruntime.ErrInvalid
	}
	q := hostruntime.DamageStartupRef{OperationID: after, CommandSHA256: cmd.SHA256()}
	if ok, e := c.allowDamageDispatch(ctx, node, q); e != nil || !ok {
		return e
	}
	authorize := c.damageGrantRequester(*cmd)
	ready := func(call context.Context) error {
		ok, e := c.allowDamageDispatch(call, node, q)
		if e != nil {
			return e
		}
		if !ok {
			return executiongrant.ErrInvalid
		}
		return nil
	}
	sign := func(call context.Context, op, digest, challenge string) (executiongrant.Grant, error) {
		var zero executiongrant.Grant
		if e := ready(call); e != nil {
			return zero, e
		}
		g, e := authorize(call, op, digest, challenge)
		if e != nil {
			return zero, e
		}
		if e = ready(call); e != nil {
			return zero, e
		}
		return g, nil
	}
	run, done := context.WithTimeout(ctx, 15*time.Minute)
	r, err := helper(run, socket, node, *cmd, sign)
	done()
	if err != nil {
		return err
	}
	if !q.Matches(r, node) {
		return errors.New("invalid recovery startup")
	}
	hash := r.SHA256()
	lookup, finish := context.WithTimeout(ctx, 15*time.Second)
	managed, err := manage(lookup, socket, node, q)
	finish()
	if err != nil {
		return err
	}
	if !q.Matches(managed, node) || managed.SHA256() != hash {
		return errors.New("changed recovery startup during handoff")
	}
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
	if c.nodeID() != node {
		return errors.New("changed recovery identity")
	}
	return c.queueDamageStartupLocked(managed)
}
