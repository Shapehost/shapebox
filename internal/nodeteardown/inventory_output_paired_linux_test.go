package nodeteardown

import (
	"context"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"golang.org/x/sys/unix"
)

func TestInventoryOutputPaired(t *testing.T) {
	requireRoot(t)
	const ws = fxData + "/runtime"
	const out = "/exports/request"
	for _, tc := range []string{"stable", "replace before pin", "replace after pin", "chmod before pin", "chmod after pin", "changed links", "review ended", "lost lock", "different plan", "different blockers", "different graph", "missing binding", "repeated review", "wrong mount", "ordinary evidence", "unbound path"} {
		t.Run(tc, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			dir, err := os.MkdirTemp("/dev/shm", "inventory-paired-")
			must(err)
			t.Cleanup(func() { must(os.RemoveAll(dir)) })
			f := newFixtureAt(t, fixtureOptions{workspace: true}, dir, fxData)
			f.mkdir(ws, 0700, 0, 0)
			f.mkdir("/exports", 0700, 0, 0)
			fs, err := openFS(dir, 0)
			must(err)
			defer fs.close()
			fd, err := fs.openDir(fxData)
			must(err)
			lock := os.NewFile(uintptr(fd), fxData)
			defer lock.Close()
			must(unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB))
			mount, err := statxMountID(fd, "")
			must(err)
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			st := f.stat(fxData)
			host := Host{DataDir: fxData, DataDevice: uint64(st.Dev), DataInode: st.Ino, MountID: strconv.FormatUint(mount, 10)}
			blockers := []Unattributed{{Object: ws + "/paired-snapshots", Reason: ReasonInventoryRequired}}
			blocked := Plan{Version: PlanVersion, Kind: PlanKind, Scope: PlanScope, Host: host,
				Install: Install{Shape: ShapeComplete, PlanDigest: f.ip.Digest},
				Objects: []Object{{Path: "/etc/example"}}, Retained: []Retained{{Object: "account:shapebox:61002"}}, Unattributed: blockers}
			blocked.Digest = blocked.digest()
			p := planner{ctx: ctx, fs: fs, env: f.env, ip: f.ip, shape: ShapeComplete, layout: serviceinstall.TeardownLayoutOf(f.ip), blockedDigest: blocked.Digest, unattributed: blockers}
			p.env.heldData = lock
			p.env.Mounts = func() ([]string, error) { return []string{"/"}, nil }
			root, err := p.pinPairedRoot(host, ws)
			must(err)
			var live unix.Stat_t
			must(unix.Fstat(root.children[0], &live))
			id := identityOf(live)
			req, graph := sum([]byte("request")), sum([]byte("graph"))
			verified := verifiedInventory{paired: true, preview: inventoryPreview{Version: 2, InstallPlanSHA256: f.ip.Digest}}
			p.pairedOutput = &pairedOutputReview{root: root, review: pairedInventoryReview{verifiedInventory: verified,
				inventoryPlanBinding: inventoryPlanBinding{requestSHA256: req, graphSHA256: graph, workspace: ws, identity: *id, blockedDigest: blocked.Digest, blockers: slices.Clone(blockers)}}}
			defer p.pairedOutput.close()
			candidate := blocked
			candidate.Unattributed = []Unattributed{}
			candidate.Applicable = true
			candidate.Objects = append(slices.Clone(blocked.Objects), Object{Path: ws, Identity: id, Class: ClassRuntime, State: "present", Disposition: DispositionRetain, Evidence: inventoryWorkspaceEvidence(req, graph)})
			candidate.Retained = append([]Retained{{Object: ws, Reason: inventoryRetentionReason}}, blocked.Retained...)
			candidate.Digest = candidate.digest()
			if !p.pairedOutput.review.matchesPlan(candidate) {
				t.Fatal("invalid fixture candidate")
			}
			replace := func() { must(os.Rename(f.host(ws), f.host(ws+".old"))); f.mkdir(ws, 0700, 0, 0) }
			switch tc {
			case "replace before pin":
				replace()
			case "chmod before pin":
				must(os.Chmod(f.host(ws), 0755))
			case "different plan":
				p.blockedDigest = sum([]byte("different"))
			case "different blockers":
				p.unattributed = nil
			case "different graph":
				candidate.Objects[1].Evidence = inventoryWorkspaceEvidence(req, req)
				candidate.Digest = candidate.digest()
			case "missing binding":
				p.pairedOutput.review.inventoryPlanBinding = inventoryPlanBinding{}
			case "repeated review":
				// Even a refused retry must retire the original chain.
				_, err := p.reviewPairedInventoryLocked(inventoryExport{}, inventoryReview{}, inventoryObservation{}, host, func() bool { return false })
				if err != errInventoryPreview || len(root.children) != 0 {
					t.Fatal("failed review retained previous workspace")
				}
			case "wrong mount":
				root.mount++
			case "ordinary evidence":
				p.pairedOutput.review.paired = false
			case "unbound path":
				if pin, err := p.pinInventoryOutputParent(out, verified); pin != nil || err != errInventoryPreview {
					t.Fatal("paired planner accepted ordinary preflight")
				}
				p.pairedOutput.close()
				p.pairedOutput = nil
				p.blockedDigest = ""
				p.unattributed = nil
				if pin, err := p.pinInventoryOutputParent(out, verified); pin != nil || err != errInventoryPreview {
					t.Fatal("paired evidence accepted by ordinary planner")
				}
			}
			pin, err := p.pinPairedInventoryOutputParent(out, candidate)
			if pin != nil {
				defer pin.close()
			}
			switch tc {
			case "stable", "replace after pin", "chmod after pin", "changed links", "review ended", "lost lock":
				must(err)
				if !pin.matches(ctx) {
					t.Fatal("stable pin refused")
				}
				switch tc {
				case "replace after pin":
					replace()
				case "chmod after pin":
					must(os.Chmod(f.host(ws), 0755))
				case "changed links":
					f.mkdir(ws+"/child", 0700, 0, 0)
				case "review ended":
					p.pairedOutput.close()
				case "lost lock":
					must(unix.Flock(fd, unix.LOCK_UN))
				}
				if pin.matches(ctx) != (tc == "stable") {
					t.Fatal("unexpected paired recheck")
				}
			default:
				if pin != nil || err != errInventoryPreview {
					t.Fatal("bad pairing accepted", err)
				}
			}
			if _, err := os.Lstat(f.host(out)); !os.IsNotExist(err) {
				t.Fatal("preflight changed output", err)
			}
		})
	}
}
