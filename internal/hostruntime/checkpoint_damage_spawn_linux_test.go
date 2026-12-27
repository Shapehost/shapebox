//go:build linux

package hostruntime

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDamageSpawnOwnership(t *testing.T) {
	for _, fault := range []string{"valid", "missing", "extra", "wrong_helper", "wrong_digest", "wrong_disk", "replaced", "refused", "commit", "commit_missing", "commit_replaced", "commit_sync"} {
		t.Run(fault, func(t *testing.T) {
			workspace, p := ownershipFixture(t)
			id := p.OperationID
			hash, err := p.SHA256()
			if err != nil {
				t.Fatal(err)
			}
			u := persistentUnspawned{
				Version: 1, Scope: "persistent_linux_unspawned", OperationID: id,
				CommandSHA256: p.CommandSHA256, BootID: p.BootID, Helper: p.Helper,
				RecordedAt: p.PreparedAtUTC.Add(-time.Second),
			}
			c := PersistentContainment{
				Version: 1, OperationID: id, CommandSHA256: p.CommandSHA256,
				PreparedSHA256: hash, HostBootID: p.BootID, Helper: p.Helper,
				Cgroup: p.Cgroup, Policy: "atomic-cgroupfd-v1", RecordedAt: p.PreparedAtUTC.Add(time.Second),
			}
			if !u.validFor(p) || !c.ValidFor(p) {
				t.Fatal("invalid spawn fixture")
			}
			if fault == "wrong_helper" {
				u.Helper.StartTicks++
			}
			if fault == "wrong_digest" {
				c.PreparedSHA256 = p.ProfileSHA256
			}
			root, dir, err := ownershipDir(workspace, true)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			defer dir.Close()
			records := map[string]any{id + unspawnedSuffix: u, id + ".prepared.json": p, id + ".containment.json": c}
			switch fault {
			case "missing":
				delete(records, id+".containment.json")
			case "extra":
				records[id+".launched.json"] = struct{}{}
			case "wrong_disk":
				other := p
				other.RootDisk.Inode += 10
				records[id+".prepared.json"] = other
			}
			for name, value := range records {
				if err := ownershipWrite(dir, name, value); err != nil {
					t.Fatal(err)
				}
			}

			calls, commits := 0, 0
			refused := errors.New("authorization refused")
			err = checkDamageSpawnOwnership(root, u, p, c, func() error {
				calls++
				switch fault {
				case "refused":
					return refused
				case "replaced":
					name := id + ".containment.json"
					path := filepath.Join(workspace, "persistent-ownership", name)
					if err := os.Rename(path, filepath.Join(workspace, "original")); err != nil {
						t.Fatal(err)
					}
					if err := ownershipWrite(dir, name, c); err != nil {
						t.Fatal(err)
					}
				}
				return nil
			}, func(held *os.File, pins [3]damageRecordPin) error {
				commits++
				if fault == "valid" {
					return nil
				}
				key := id + unspawnedSuffix
				if fault == "commit_missing" || fault == "commit_replaced" {
					if e := os.Rename(filepath.Join(workspace, "persistent-ownership", key), filepath.Join(workspace, "original")); e != nil {
						t.Fatal(e)
					}
					if fault == "commit_replaced" {
						if e := ownershipWrite(dir, key, u); e != nil {
							t.Fatal(e)
						}
					}
				}
				if fault == "commit_sync" {
					prior := durableHook
					defer func() { durableHook = prior }()
					durableHook = func(op durableOp) error {
						if op.Kind == "dirfsync" && op.Label == "unspawned:damage-spawn" && !op.Done {
							return refused
						}
						return nil
					}
				}
				return commitDamageSpawn(root, held, id, pins[0])
			})
			switch fault {
			case "valid", "commit", "commit_missing", "commit_replaced", "commit_sync":
				if commits != 1 {
					t.Fatal("commit count", commits)
				}
			default:
				if commits != 0 {
					t.Fatal("unexpected commit")
				}
			}
			switch fault {
			case "commit", "commit_missing", "commit_replaced", "commit_sync":
				if fault == "commit_sync" && !errors.Is(err, refused) {
					t.Fatal("missing directory sync refusal", err)
				}
				if (err == nil) != (fault == "commit") || calls != 1 {
					t.Fatalf("commit calls=%d err=%v", calls, err)
				}
				if fault != "commit_replaced" {
					if e := ownershipRecordAbsent(dir, id+unspawnedSuffix); e != nil {
						t.Fatal(e)
					}
					delete(records, id+unspawnedSuffix)
				}
			case "valid":
				if err != nil || calls != 1 {
					t.Fatalf("valid guard calls=%d err=%v", calls, err)
				}
			case "refused":
				if !errors.Is(err, refused) || calls != 1 {
					t.Fatalf("guard refusal calls=%d err=%v", calls, err)
				}
			case "replaced":
				if err == nil || calls != 1 {
					t.Fatalf("replacement calls=%d err=%v", calls, err)
				}
			default:
				if err == nil || calls != 0 {
					t.Fatalf("invalid ownership calls=%d err=%v", calls, err)
				}
			}

			// Even a refused or interrupted launch must retain all journal evidence.
			for name, value := range records {
				want, err := json.Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
				got, err := os.ReadFile(filepath.Join(workspace, "persistent-ownership", name))
				if err != nil || !bytes.Equal(got, want) {
					t.Fatalf("record %s changed or missing: %v", name, err)
				}
			}
		})
	}
}
