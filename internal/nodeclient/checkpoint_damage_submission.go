package nodeclient

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// queueDamageStartupLocked retains the exact helper result before delivery.
// An outbound record alone cannot participate in lifecycle reconciliation.
func (c *Client) queueDamageStartupLocked(r hostruntime.CheckpointDamageRecoveryResult) error {
	accepted, err := c.readDamageStartupsLocked()
	if err != nil {
		return err
	}
	if prior, ok := accepted[r.Status.OperationID]; ok {
		if prior.SHA256() != r.SHA256() {
			return errors.New("conflicting accepted startup")
		}
		return nil
	}
	return c.writeStartupLocked(damageStartupOutbox, r)
}

// Retain both journals. Skip accepted results and rotate before I/O
// so a refusal cannot monopolize delivery. No helper calls on replay.
func (c *Client) retryDamageStartup(ctx context.Context) error {
	if !c.lifecycleMu.TryLock() {
		return nil
	}
	defer c.lifecycleMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	pending, err := c.readStartupInventoryLocked(damageStartupOutbox)
	if err != nil || len(pending) == 0 {
		return err
	}
	accepted, err := c.readDamageStartupsLocked()
	if err != nil {
		return err
	}
	ids := make([]string, 0, len(pending))
	for id, r := range pending {
		if prior, ok := accepted[id]; ok {
			if prior.SHA256() != r.SHA256() {
				return errors.New("conflicting startup inventories")
			}
			continue
		}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return nil
	}
	sort.Strings(ids)
	i := sort.Search(len(ids), func(i int) bool { return ids[i] > c.damageStartupCursor })
	c.damageStartupCursor = ids[i%len(ids)]
	r := pending[c.damageStartupCursor]
	var stored struct {
		ResultSHA256 string `json:"result_sha256"`
	}
	if err = c.postBounded(ctx, "/v1/nodes/checkpoints/damage-startup", r, &stored, true, 65536, 1024); err != nil {
		return err
	}
	if stored.ResultSHA256 != r.SHA256() {
		return errors.New("startup storage digest mismatch")
	}
	return c.confirmDamageStartupLocked(ctx, r)
}

type damageStartupHelper func(context.Context, string, string, hostruntime.DamageStartupRef) (hostruntime.CheckpointDamageRecoveryResult, error)

func (c *Client) SetRuntimeDamageStartup(helper damageStartupHelper) {
	c.setLifecycleHook(func() { c.runtimeDamageStartup = helper })
}

// Recover a missing reply from the original helper. Discovery never
// grants launch authority. A local result always takes precedence.
func (c *Client) recoverDamageStartup(ctx context.Context) error {
	if !c.lifecycleMu.TryLock() {
		return nil
	}
	defer c.lifecycleMu.Unlock()
	if c.runtimeDamageStartup == nil || c.cfg.HelperSocket == "" {
		return nil
	}
	local := c.nodeIdentity.Load()
	if c.lock == nil || local == nil || *local == "" {
		return errors.New("missing startup identity")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var page struct {
		Attempt *hostruntime.DamageStartupRef `json:"attempt"`
	}
	if err := c.post(ctx, "/v1/nodes/checkpoints/damage-startup-next", map[string]string{"after": c.damageLookupCursor}, &page, true); err != nil {
		var refusal *RequestError
		if errors.As(err, &refusal) && refusal.Status == 404 {
			return nil
		}
		return err
	}
	if page.Attempt == nil {
		c.damageLookupCursor = ""
		return nil
	}
	q := *page.Attempt
	if !q.Valid() || q.OperationID <= c.damageLookupCursor {
		return errors.New("invalid startup reference")
	}
	c.damageLookupCursor = q.OperationID
	for _, journal := range []string{damageStartupOutbox, damageStartupJournal} {
		records, err := c.readStartupInventoryLocked(journal)
		if err != nil {
			return err
		}
		if prior, ok := records[q.OperationID]; ok {
			if !q.Matches(prior, *local) {
				return errors.New("conflicting local startup")
			}
			return nil
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	r, err := c.runtimeDamageStartup(ctx, c.cfg.HelperSocket, *local, q)
	if err != nil {
		return err
	}
	if !q.Matches(r, *local) {
		return errors.New("invalid startup lookup reply")
	}
	return c.queueDamageStartupLocked(r)
}
