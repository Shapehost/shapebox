package main

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/userclient"
)

func printSnapshotRecovery(out io.Writer, raw json.RawMessage) error {
	var v machines.SnapshotRecoveryView
	if err := json.Unmarshal(raw, &v); err != nil {
		return err
	}
	fmt.Fprintf(out, "Snapshot recovery — project %s\nObserved: %s\nCurrent reservations are MiB, not measured object sizes. Retention: manual; no automatic expiry.\nDeleting a local snapshot leaves its publications and their remote reservations in place.\nActions are advisory; admission rechecks access, readiness and capacity. Live capture unavailable.\n", v.ProjectID, v.ObservedAt.Format("2006-01-02T15:04:05Z07:00"))
	if len(v.Snapshots) > 0 || len(v.Publications) > 0 {
		fmt.Fprintln(out, "Fork disclosure:", forkScope)
	}
	actions := func(a map[string]machines.RecoveryAction) {
		keys := make([]string, 0, len(a))
		for key := range a {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			state := "unavailable"
			if a[key].Eligible {
				state = "request available"
			}
			fmt.Fprintf(out, "  %s: %s — %s\n", key, state, a[key].Reason)
		}
	}
	sourceID := func(id string) string {
		if id == "" {
			return "unavailable"
		}
		return fmt.Sprintf("%q", id)
	}
	for _, s := range v.Snapshots {
		sizes := "unavailable"
		if m := s.Snapshot.Manifest; !s.ManifestInvalid && m != nil && m.Root.Bytes > 0 && m.Data.Bytes > 0 {
			sizes = fmt.Sprintf("root %d bytes, data %d bytes", m.Root.Bytes, m.Data.Bytes)
		}
		fmt.Fprintf(out, "Snapshot %s: %s; consistency %s; historical durability %s; local available %t\n  Source machine: %s\n  Captured disk sizes: %s\n  Current local reservation: %d MiB; restore references %d; transfer references %d\n", s.Snapshot.ID, s.Snapshot.State, s.Consistency, s.Durability, s.LocalAvailable, sourceID(s.Snapshot.SourceMachineID), sizes, s.LocalReservedMiB, s.RestoreReferences, s.TransferReferences)
		actions(s.Actions)
	}
	for _, p := range v.Publications {
		state := p.Publication.State
		if state == "released" {
			state = "verified; source export released"
		}
		fmt.Fprintf(out, "Publication %s: %s; %s; off-host durability NOT qualified\n  Source snapshot: %s\n  Current remote reservation: %d MiB; staging %d MiB; source reference held %t; restore references %d\n", p.Publication.ID, state, p.StorageLabel, sourceID(p.Publication.SnapshotID), p.RemoteReservedMiB, p.StagingReservedMiB, p.SourceReferenceHeld, p.RestoreReferences)
		pub := p.Publication
		if refusal := pub.CancellationRefusal; state == "canceling" && refusal != nil &&
			pub.ID != "" && pub.NodeID != "" && pub.CancelOperationID != "" &&
			refusal.PublicationID == pub.ID && refusal.NodeID == pub.NodeID && refusal.CancelOperationID == pub.CancelOperationID {
			fmt.Fprintf(out, "  Cancellation refused by node: %q\n  Journal records: %d\n  Refusals: %d\n  First refusal: %s\n  Last refusal: %s\n",
				refusal.Reason, refusal.JournalRecords, refusal.Refusals, refusal.FirstRefusedAt.Format(time.RFC3339Nano), refusal.LastRefusedAt.Format(time.RFC3339Nano))
			fmt.Fprintln(out, "  Cancellation is still pending. Run shapebox user snapshot-recovery again to refresh the status.")
		}
		retention := p.Retention
		if retention == "" {
			retention = "Retained"
		}
		fmt.Fprintf(out, "  Retention: %s\n", retention)
		if p.Actions["delete-revoke"].Eligible {
			if p.Retention == "tombstoned" && userclient.ValidTombstoneOperationID(p.TombstoneOperationID) {
				fmt.Fprintf(out, "  Undo delete targets this deletion. Use --tombstone-operation %q with publication-delete-revoke.\n", p.TombstoneOperationID)
			} else {
				p.Actions["delete-revoke"] = machines.RecoveryAction{Reason: "Cannot confirm the pending deletion. Refresh recovery."}
			}
		}
		if state == "canceled_dispatched" && p.RemoteReservedMiB > 0 && p.Retention != "collected" {
			switch deletion := p.Actions["delete"]; {
			case p.Retention == "tombstoned" || p.Retention == "collecting":
				fmt.Fprintln(out, "  Next step: Deletion is pending. Refresh recovery after collection to verify the remote reservation reaches 0 MiB.")
			case p.Retention == "" && deletion.Eligible:
				fmt.Fprintln(out, "  Next step: The export stopped. To release the remaining remote reservation, request deletion separately with shapebox user publication-delete. Refresh recovery after collection to verify 0 MiB.")
			case deletion.Reason == "":
				fmt.Fprintln(out, "  Next step: The remote reservation remains. Ask an operator to check this publication.")
			}
		}
		actions(p.Actions)
	}
	for _, r := range v.Restores {
		fmt.Fprintf(out, "Import machine %s: %s; publication %s; operation %s\n  Current staging: %d MiB; reference held %t\n", r.MachineID, r.State, r.PublicationID, r.OperationID, r.StagingReservedMiB, r.ReferenceHeld)
		if failure := r.Failure; failure != nil {
			fmt.Fprintf(out, "  Last import failure: %s\n  Failures counted toward automatic abort: %d\n", failure.LastClass, failure.TerminalFailures)
			if failure.Terminal {
				fmt.Fprintf(out, "  Terminal failure: %s\n", failure.TerminalClass)
			}
		}
		actions(r.Actions)
	}
	if v.NextRestoreBefore != "" {
		fmt.Fprintf(out, "For older imports, run snapshot-recovery again with --restore-before %s\n", v.NextRestoreBefore)
	}
	return nil
}
