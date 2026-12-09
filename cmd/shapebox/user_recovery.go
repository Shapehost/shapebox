package main

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"

	"github.com/shapehost/shapebox/internal/machines"
)

func printSnapshotRecovery(out io.Writer, raw json.RawMessage) error {
	var v machines.SnapshotRecoveryView
	if err := json.Unmarshal(raw, &v); err != nil {
		return err
	}
	fmt.Fprintf(out, "Snapshot recovery — project %s\nObserved: %s\nCurrent reservations are MiB, not measured object sizes. Retention: manual; no automatic expiry.\nActions are advisory; admission rechecks access, readiness and capacity. Live capture unavailable.\n", v.ProjectID, v.ObservedAt.Format("2006-01-02T15:04:05Z07:00"))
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
	for _, s := range v.Snapshots {
		fmt.Fprintf(out, "Snapshot %s: %s; consistency %s; historical durability %s; local available %t\n  Current local reservation: %d MiB; restore references %d; transfer references %d\n", s.Snapshot.ID, s.Snapshot.State, s.Consistency, s.Durability, s.LocalAvailable, s.LocalReservedMiB, s.RestoreReferences, s.TransferReferences)
		actions(s.Actions)
	}
	for _, p := range v.Publications {
		state := p.Publication.State
		if state == "released" {
			state = "verified; source export released"
		}
		fmt.Fprintf(out, "Publication %s: %s; %s; off-host durability NOT qualified\n  Current remote reservation: %d MiB; staging %d MiB; source reference held %t; restore references %d\n", p.Publication.ID, state, p.StorageLabel, p.RemoteReservedMiB, p.StagingReservedMiB, p.SourceReferenceHeld, p.RestoreReferences)
		actions(p.Actions)
	}
	for _, r := range v.Restores {
		fmt.Fprintf(out, "Import machine %s: %s; publication %s; operation %s\n  Current staging: %d MiB; reference held %t\n", r.MachineID, r.State, r.PublicationID, r.OperationID, r.StagingReservedMiB, r.ReferenceHeld)
		actions(r.Actions)
	}
	return nil
}
