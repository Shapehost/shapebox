package nodeclient

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// queueDamageStartup retains the exact helper result before delivery.
// An outbound record alone cannot participate in lifecycle reconciliation.
func (c *Client) queueDamageStartup(r hostruntime.CheckpointDamageRecoveryResult) error {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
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
