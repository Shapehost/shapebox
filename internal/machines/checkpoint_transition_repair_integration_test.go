//go:build integration

package machines

import (
	"github.com/shapehost/shapebox/internal/hostruntime"
	"strings"
	"testing"
	"time"
)

func TestTransitionRepairRequiresExactExpiredRecordedAuthority(t *testing.T) {
	withShortLaunch(t, func(x shortLaunch) error {
		_, _, err := x.s.requestTransitionRepair(x.ctx, "admin", execProject, x.r.Command.MachineID, "repair", transitionExpectedOwner(x.r), x.authority)
		return err
	}, "live grant authorizes terminal-only claim fence", func(x shortLaunch) {
		s, db, ctx, cert, r, c, grant, authority := x.s, x.db, x.ctx, x.cert, x.r, x.r.Command, x.grant, x.authority
		var err error
		time.Sleep(time.Until(grant.Payload.ExpiresAt) + time.Millisecond)
		bad := authority
		bad.Grant.Signature = strings.Repeat("a", len(bad.Grant.Signature))
		if _, _, err = s.requestTransitionRepair(ctx, "admin", execProject, c.MachineID, "bad", transitionExpectedOwner(r), bad); err == nil {
			t.Fatal("forged authority repairs claim")
		}
		op, replay, err := s.requestTransitionRepair(ctx, "admin", execProject, c.MachineID, "repair", transitionExpectedOwner(r), authority)
		if err != nil || replay || op.Command.RepairAuthorization == nil {
			t.Fatal("explicit repair request", err)
		}
		_, replay, err = s.requestTransitionRepair(ctx, "admin", execProject, c.MachineID, "repair", transitionExpectedOwner(r), authority)
		if err != nil || !replay {
			t.Fatal("repair replay", err)
		}
		if _, _, err = s.requestTransitionTerminal(ctx, "admin", execProject, c.MachineID, "repair", "never_launched", transitionExpectedOwner(r)); err == nil {
			t.Fatal("repair authority omitted from idempotency")
		}
		tq, _, err := s.prepareTransitionTerminal(ctx, cert, op.Command.OperationID, op.Command.SHA256())
		if err != nil {
			t.Fatal("repair prepare", err)
		}
		tp := hostruntime.TransitionTerminalPreparation{Version: 1, CommandSHA256: op.Command.SHA256(), RequestSHA256: tq.SHA256(), SessionID: strings.Repeat("7", 32), InventorySHA256: strings.Repeat("8", 64), PreparedAt: tq.IssuedAt, ExpiresAt: tq.ExpiresAt}
		if _, err = s.authorizeTransitionTerminal(ctx, cert, hostruntime.TransitionTerminalExecution{Command: op.Command, Preparation: tp}); err != nil {
			t.Fatal("repair terminal authority", err)
		}
		var held bool
		if err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id=$1 AND compute_released_at IS NULL AND disk_released_at IS NULL AND released_at IS NULL) AND NOT EXISTS(SELECT 1 FROM checkpoint_resume_copy_releases WHERE resume_operation_id=$2)`, c.MachineID, c.OperationID).Scan(&held); err != nil || !held {
			t.Fatal("repair authorization released debt", err)
		}
	})
}

func TestTransitionNoDeliveryRequiresExactExpiredRecordedAuthority(t *testing.T) {
	withShortLaunch(t, func(x shortLaunch) error {
		_, _, err := x.s.requestTransitionNoDelivery(x.ctx, "admin", execProject, x.r.Command.MachineID, "repair", transitionExpectedOwner(x.r), x.authority)
		return err
	}, "live grant authorizes terminal-only claim fence", func(x shortLaunch) {
		s, db, ctx, cert, r, c, grant, authority := x.s, x.db, x.ctx, x.cert, x.r, x.r.Command, x.grant, x.authority
		var err error
		time.Sleep(time.Until(grant.Payload.ExpiresAt) + time.Millisecond)
		bad := authority
		bad.Grant.Signature = strings.Repeat("a", len(bad.Grant.Signature))
		if _, _, err = s.requestTransitionNoDelivery(ctx, "admin", execProject, c.MachineID, "bad", transitionExpectedOwner(r), bad); err == nil {
			t.Fatal("forged authority repairs claim")
		}
		op, replay, err := s.requestTransitionNoDelivery(ctx, "admin", execProject, c.MachineID, "repair", transitionExpectedOwner(r), authority)
		if err != nil || replay || op.Command.RepairAuthorization == nil || !op.Command.NoDelivery {
			t.Fatal("explicit repair request", err)
		}
		_, replay, err = s.requestTransitionNoDelivery(ctx, "admin", execProject, c.MachineID, "repair", transitionExpectedOwner(r), authority)
		if err != nil || !replay {
			t.Fatal("repair replay", err)
		}
		if _, _, err = s.requestTransitionTerminal(ctx, "admin", execProject, c.MachineID, "repair", "never_launched", transitionExpectedOwner(r)); err == nil {
			t.Fatal("repair authority omitted from idempotency")
		}
		if _, _, err = s.requestTransitionRepair(ctx, "admin", execProject, c.MachineID, "repair", transitionExpectedOwner(r), authority); err == nil {
			t.Fatal("no-delivery mode omitted from idempotency")
		}
		tq, _, err := s.prepareTransitionTerminal(ctx, cert, op.Command.OperationID, op.Command.SHA256())
		if err != nil {
			t.Fatal("repair prepare", err)
		}
		tp := hostruntime.TransitionTerminalPreparation{Version: 1, CommandSHA256: op.Command.SHA256(), RequestSHA256: tq.SHA256(), SessionID: strings.Repeat("7", 32), InventorySHA256: strings.Repeat("8", 64), PreparedAt: tq.IssuedAt, ExpiresAt: tq.ExpiresAt}
		if _, err = s.authorizeTransitionTerminal(ctx, cert, hostruntime.TransitionTerminalExecution{Command: op.Command, Preparation: tp}); err != nil {
			t.Fatal("repair terminal authority", err)
		}
		var held bool
		if err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id=$1 AND compute_released_at IS NULL AND disk_released_at IS NULL AND released_at IS NULL) AND NOT EXISTS(SELECT 1 FROM checkpoint_resume_copy_releases WHERE resume_operation_id=$2)`, c.MachineID, c.OperationID).Scan(&held); err != nil || !held {
			t.Fatal("repair authorization released debt", err)
		}
	})
}
