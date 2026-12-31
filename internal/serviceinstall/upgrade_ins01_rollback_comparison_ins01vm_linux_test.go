//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestINS01RollbackComparison(t *testing.T) {
	if os.Geteuid() != 0 || os.Getegid() != 0 || rootPath(os.TempDir(), true) != nil {
		t.Skip("requires root-owned test storage")
	}
	for _, trial := range []string{"complete", "existing file", "unreviewed name", "issuer head", "source", "stale invocation", "missing sample", "tampered record", "same bytes new file", "restored generation", "cancelled", "second registration", "same receipt", "pending marker"} {
		t.Run(trial, func(t *testing.T) {
			o, f := ins01RollbackWitnessFixture(t, 8)
			now := f.now.Add(12 * time.Second)
			e, ok := o.rollbackEvidence(now, now.Add(20*time.Second))
			if !ok || e.Rollback == nil {
				t.Fatal("fixture")
			}
			r := e.Rollback.Registration
			root := t.TempDir()
			dir, err := os.Open(root)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			base := hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: f.e.Generation, RestrictedNetwork: true, SHA256: f.e.Generation.SHA256()}
			c := ins01Comparison{source: base, restored: base, dir: dir}
			c.restored.Generation.CgroupInode = o.inode
			c.restored.SHA256 = c.restored.Generation.SHA256()
			a := upgradeUnitObservation{invocation: strings.Repeat("a", 32), started: 1, changed: 1}
			b := upgradeUnitObservation{invocation: strings.Repeat("b", 32), started: 2, changed: 2}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			before := filepath.Join(root, "before.json")
			after := filepath.Join(root, "after.json")
			write := func(name string, v []byte) {
				t.Helper()
				if err := os.WriteFile(name, v, 0600); err != nil {
					t.Fatal(err)
				}
			}
			first := false
			switch trial {
			case "existing file":
				write(before, []byte("existing"))
				first = true
			case "unreviewed name":
				if _, err := c.put(ctx, "other.json", []byte("value")); err == nil {
					t.Fatal("other name")
				}
				return
			case "issuer head":
				e.Head.HeadSHA256 = hash([]byte("drift"))
				first = true
			case "source":
				c.source.RestrictedNetwork = false
				first = true
			}
			err = c.before(ctx, o.in.Enrollment.Node, a, e.Head, r)
			if first {
				if err == nil {
					t.Fatal("unreviewed input")
				}
				if trial == "existing file" {
					if got, err := os.ReadFile(before); err != nil || string(got) != "existing" {
						t.Fatal("replaced existing result")
					}
				}
				return
			}
			if err != nil {
				t.Fatal("capture", err)
			}
			raw, err := os.ReadFile(before)
			var pre ins01ComparisonStart
			if err != nil || !bytes.Equal(raw, c.raw) || json.Unmarshal(raw, &pre) != nil ||
				pre.Registration != r || pre.Head != e.Head || pre.Node != r.Node || pre.Source.SHA256 != base.SHA256 || pre.SourceInvocation != a.invocation {
				t.Fatal("original registration")
			}
			digest := hash([]byte("terminal receipt"))
			switch trial {
			case "stale invocation":
				b.invocation = a.invocation
			case "missing sample":
				c.restored = hostruntime.GenerationObservation{}
			case "tampered record":
				write(before, []byte("drift"))
			case "same bytes new file":
				if err := os.Rename(before, filepath.Join(root, "old")); err != nil {
					t.Fatal(err)
				}
				write(before, raw)
				if err := os.Remove(filepath.Join(root, "old")); err != nil {
					t.Fatal(err)
				}
			case "restored generation":
				c.restored.Generation.Kernel = "different"
				c.restored.SHA256 = c.restored.Generation.SHA256()
			case "cancelled":
				cancel()
			case "second registration":
				if c.before(ctx, o.in.Enrollment.Node, a, e.Head, r) == nil {
					t.Fatal("second capture")
				}
				return
			case "same receipt":
				digest = r.Binding.FromReceiptSHA256
			}
			checks := 0
			fresh := func(context.Context) bool { checks++; return trial != "pending marker" }
			err = c.after(ctx, r, a, b, digest, fresh)
			if trial != "complete" {
				if err == nil {
					t.Fatal("accepted drift")
				}
				if _, e := os.Lstat(after); !os.IsNotExist(e) {
					t.Fatal("published partial result")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(after)
			var end ins01ComparisonEnd
			if err != nil || json.Unmarshal(data, &end) != nil || end.BeforeSHA256 != hash(raw) || end.ReceiptSHA256 != digest ||
				end.RestoredInvocation != b.invocation || end.Restored.SHA256 != r.Generation || !end.PendingMarkerAbsent {
				t.Fatal("restored sample")
			}
			if checks != 2 {
				t.Fatal("missing journal check")
			}
			if c.after(ctx, r, a, b, digest, fresh) == nil {
				t.Fatal("duplicated result")
			}
		})
	}
}
