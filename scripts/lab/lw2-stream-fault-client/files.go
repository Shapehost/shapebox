package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"

	"github.com/ccycv/agents-cloud/internal/userclient"
)

// files runs the J2 steps through the CLI's own client (it takes the state
// directory's lock, so the driver never runs it beside vmctl):
//   - j2-stage: admit a PUT transfer, prepare it and stream the input, and stop
//     at "prepared" (no Commit);
//   - j2-commit: send Commit once and record the answer, typed refusal or not;
//   - j2-status: read the transfer's control-plane phase;
//   - j2-release: send Release once and record the answer.
func files(ctx context.Context, o options, out io.Writer) error {
	c, e := userclient.Open(userclient.Config{Origin: o.origin, CAFile: o.ca, StateDirectory: o.state})
	if e != nil {
		return fail("cli_state_unavailable")
	}
	defer c.Close()
	switch o.mode {
	case "j2-stage":
		payload, e := protected(o.input, 1<<20)
		if e != nil {
			return e
		}
		sum := sha256.Sum256(payload)
		t, e := c.CreateFileTransfer(ctx, o.request, o.project, o.machine, userclient.FileTransferInput{Action: "put", Name: o.name, Size: int64(len(payload)), ContentSHA256: hex.EncodeToString(sum[:])})
		if e != nil {
			return e
		}
		emit(out, map[string]any{"stage": "admitted", "transfer_id": t.ID, "phase": t.Phase})
		t, e = c.FileTransferAction(ctx, o.project, o.machine, t.ID, "prepare")
		if e != nil {
			return e
		}
		if t.Command == nil {
			return fail("command_missing")
		}
		status, e := c.StreamFileTransfer(ctx, o.project, o.machine, t, bytes.NewReader(payload), nil)
		if e != nil {
			return e
		}
		if status.State != "prepared" || !status.ValidFor(*t.Command) || status.Descriptor == nil {
			return fail("not_prepared")
		}
		emit(out, map[string]any{"stage": "prepared", "transfer_id": t.ID, "size": status.Descriptor.Size, "content_sha256": status.Descriptor.ContentSHA256, "guest_state": status.State})
		return nil
	case "j2-commit", "j2-status", "j2-release":
		action := map[string]string{"j2-commit": "commit", "j2-status": "", "j2-release": "release"}[o.mode]
		t, e := c.FileTransferAction(ctx, o.project, o.machine, o.transfer, action)
		var api *userclient.APIError
		if errors.As(e, &api) {
			emit(out, map[string]any{"stage": o.mode, "refused": true, "http_status": api.Status, "code": api.Code})
			return nil
		}
		if e != nil {
			return fail("transfer_call_failed")
		}
		receipt := ""
		if t.Receipt != nil {
			receipt = t.Receipt.State
		}
		emit(out, map[string]any{"stage": o.mode, "refused": false, "transfer_id": t.ID, "phase": t.Phase, "receipt_state": receipt})
		return nil
	}
	return errInvalid
}
