//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func stagedFixture(t *testing.T) (*PersistentNetwork, *poolKernel, PersistentNetworkStage) {
	t.Helper()
	requireForwarding(t)
	requirePoolTransactionLock(t)
	k := newPoolKernel()
	n := poolFixture(t, k, privatePoolWorkspace(t), strings.Repeat("d", 32))
	n.namespaceIdentity = func() (ObjectIdentity, error) { return ObjectIdentity{Device: 1, Inode: 42}, nil }
	n.net.executor = func(ctx context.Context, input, binary string, args ...string) ([]byte, error) {
		if strings.Join(args, " ") == "link set "+n.net.outer+" up" {
			t.Fatal("staged setup transiently opened gate")
		}
		return k.run(ctx, input, binary, args...)
	}
	stage, e := n.SetupForRestore(context.Background(), 61002)
	if e != nil {
		t.Fatal(e)
	}
	n.net.executor = k.run
	return n, k, stage
}
func TestRestoreNetworkClosedActivationAndCleanup(t *testing.T) {
	n, k, stage := stagedFixture(t)
	ctx := context.Background()
	if linkUp(k.links[""][n.net.outer]) || n.active {
		t.Fatal("staged gate open")
	}
	for _, route := range k.routes {
		if route.Destination == persistentPoolAddresses(n.claim.Slot).GuestSubnet {
			t.Fatal("closed stage has guest route")
		}
	}
	if e := n.VerifyClosedForRestore(ctx, stage); e != nil {
		t.Fatal(e)
	}
	if e := VerifyReleasedPersistentNetworkHistory(n.workspace); e == nil {
		t.Fatal("held stage accepted as released")
	}
	result, e := n.ActivateForRestore(ctx, stage)
	if e != nil || result.Stage != stage {
		t.Fatalf("activate %v", e)
	}
	if !linkUp(k.links[""][n.net.outer]) || !n.active {
		t.Fatal("activation missing")
	}
	n.net.executor = func(ctx context.Context, input, binary string, args ...string) ([]byte, error) {
		if strings.Join(args, " ") == "link set "+n.net.outer+" up" {
			t.Fatal("replay mutated gate")
		}
		return k.run(ctx, input, binary, args...)
	}
	if replay, e := n.ActivateForRestore(ctx, stage); e != nil || replay != result {
		t.Fatalf("exact replay %v", e)
	}
	n.net.executor = k.run
	if e = n.Close(ctx); e != nil {
		t.Fatal(e)
	}
	if e = VerifyReleasedPersistentNetworkHistory(n.workspace); e != nil {
		t.Fatal(e)
	}
}
func TestRestoreNetworkRefusesChangedKernelOrReceipt(t *testing.T) {
	for _, kind := range []string{"receipt", "outer-index", "outer-alias", "outer-up", "tap-index", "namespace", "route", "early-host-route", "policy"} {
		t.Run(kind, func(t *testing.T) {
			n, k, stage := stagedFixture(t)
			switch kind {
			case "receipt":
				stage.ClaimSHA256 = strings.Repeat("0", 64)
			case "outer-index":
				l := k.links[""][n.net.outer]
				l.Index++
				k.links[""][n.net.outer] = l
			case "outer-alias":
				l := k.links[""][n.net.outer]
				l.Alias = "foreign"
				k.links[""][n.net.outer] = l
			case "outer-up":
				l := k.links[""][n.net.outer]
				l.Flags = []string{"UP"}
				k.links[""][n.net.outer] = l
			case "tap-index":
				l := k.links[n.claim.Namespace]["tap0"]
				l.Index++
				k.links[n.claim.Namespace]["tap0"] = l
			case "namespace":
				n.namespaceIdentity = func() (ObjectIdentity, error) { return ObjectIdentity{Device: 1, Inode: 43}, nil }
			case "early-host-route":
				a := persistentPoolAddresses(n.claim.Slot)
				k.routes = append(k.routes, poolRoute{Destination: a.GuestSubnet, Gateway: a.PeerIP, Dev: n.net.outer})
			case "route":
				k.nsRoutes[n.claim.Namespace] = nil
			case "policy":
				k.tables[""][n.net.table] += "foreign"
			}
			if _, e := n.ActivateForRestore(context.Background(), stage); e == nil {
				t.Fatal("drift admitted")
			}
			if _, e := os.Stat(filepath.Join(n.workspace, "persistent-network", n.claim.ID+".activation-intent.json")); !os.IsNotExist(e) {
				t.Fatal("activation intent written before validation")
			}
		})
	}
}
func TestRestoreNetworkInterruptedActivationRequiresCleanup(t *testing.T) {
	n, k, stage := stagedFixture(t)
	n.net.executor = func(ctx context.Context, input, binary string, args ...string) ([]byte, error) {
		if strings.Join(args, " ") == "link set "+n.net.outer+" up" {
			return nil, errors.New("injected activation failure")
		}
		return k.run(ctx, input, binary, args...)
	}
	if _, e := n.ActivateForRestore(context.Background(), stage); e == nil {
		t.Fatal("injection missed")
	}
	n.net.executor = k.run
	if _, e := n.ActivateForRestore(context.Background(), stage); e == nil {
		t.Fatal("uncertain activation replayed")
	}
	if e := n.Close(context.Background()); e != nil {
		t.Fatal(e)
	}
	if e := VerifyReleasedPersistentNetworkHistory(n.workspace); e != nil {
		t.Fatal(e)
	}
}
func TestRestoreNetworkStageCleanupAndMalformedHistory(t *testing.T) {
	n, _, _ := stagedFixture(t)
	if e := n.Close(context.Background()); e != nil {
		t.Fatal(e)
	}
	if e := VerifyReleasedPersistentNetworkHistory(n.workspace); e != nil {
		t.Fatal(e)
	}
	// Active without the required activation intent must not be accepted, even
	// if all fields match and a released receipt exists.
	if e := writePool(n.workspace, ".active.json", n.claim); e != nil {
		t.Fatal(e)
	}
	if _, e := readPool(n.workspace); e == nil {
		t.Fatal("missing transition accepted")
	}
}

func TestRestoreNetworkAmbiguousOpenedGateRequiresDrain(t *testing.T) {
	n, k, stage := stagedFixture(t)
	n.net.executor = func(ctx context.Context, input, binary string, args ...string) ([]byte, error) {
		if strings.Join(args, " ") == "link set "+n.net.outer+" up" {
			if _, e := k.run(ctx, input, binary, args...); e != nil {
				return nil, e
			}
			return nil, errors.New("reply lost after kernel mutation")
		}
		return k.run(ctx, input, binary, args...)
	}
	if _, e := n.ActivateForRestore(context.Background(), stage); e == nil {
		t.Fatal("injection missed")
	}
	if linkUp(k.links[""][n.net.outer]) || n.active {
		t.Fatal("ambiguous activation did not close the gate")
	}
	n.net.executor = k.run
	if _, e := n.ActivateForRestore(context.Background(), stage); e == nil {
		t.Fatal("ambiguous open gate adopted")
	}
	if e := n.VerifyClosedForRestore(context.Background(), stage); e == nil {
		t.Fatal("interrupted activation intent attested replayable")
	}
	if e := n.Close(context.Background()); e != nil {
		t.Fatal(e)
	}
	if e := VerifyReleasedPersistentNetworkHistory(n.workspace); e != nil {
		t.Fatal(e)
	}
	if _, exists := k.links[""][n.net.outer]; exists {
		t.Fatal("gate resource retained")
	}
}

func TestRestoreNetworkRouteFailureClosesGateAndRetainsIntent(t *testing.T) {
	for _, lostReply := range []bool{false, true} {
		t.Run(map[bool]string{false: "refused", true: "committed-reply-lost"}[lostReply], func(t *testing.T) {
			n, k, stage := stagedFixture(t)
			n.net.executor = func(ctx context.Context, input, binary string, args ...string) ([]byte, error) {
				if len(args) > 1 && args[0] == "route" && args[1] == "add" {
					if lostReply {
						if _, e := k.run(ctx, input, binary, args...); e != nil {
							return nil, e
						}
					}
					return nil, errors.New("injected route result")
				}
				return k.run(ctx, input, binary, args...)
			}
			if _, e := n.ActivateForRestore(context.Background(), stage); e == nil {
				t.Fatal("route failure credited")
			}
			if linkUp(k.links[""][n.net.outer]) || n.active {
				t.Fatal("failed activation left gate open")
			}
			for _, r := range k.routes {
				if r.Destination == persistentPoolAddresses(n.claim.Slot).GuestSubnet {
					t.Fatal("guest route remained")
				}
			}
			entries, e := readPool(n.workspace)
			if e != nil || !entries[n.claim.ID].ActivationIntent || entries[n.claim.ID].Active || entries[n.claim.ID].Released {
				t.Fatalf("intent not retained: %v", e)
			}
			n.net.executor = k.run
			if _, e = n.ActivateForRestore(context.Background(), stage); e == nil {
				t.Fatal("failed activation replayed")
			}
			if e = n.Close(context.Background()); e != nil {
				t.Fatal(e)
			}
		})
	}
}

func TestRestoreNetworkRollbackFailureRetainsRecoveryBoundary(t *testing.T) {
	for _, fault := range []string{"down-refused", "foreign-link"} {
		t.Run(fault, func(t *testing.T) {
			n, k, stage := stagedFixture(t)
			n.net.executor = func(ctx context.Context, input, binary string, args ...string) ([]byte, error) {
				if len(args) > 1 && args[0] == "route" && args[1] == "add" {
					if fault == "foreign-link" {
						l := k.links[""][n.net.outer]
						l.Alias = "foreign"
						k.links[""][n.net.outer] = l
					}
					return nil, errors.New("route refused")
				}
				if strings.Join(args, " ") == "link set "+n.net.outer+" down" && fault == "down-refused" {
					return nil, errors.New("down refused")
				}
				return k.run(ctx, input, binary, args...)
			}
			if _, e := n.ActivateForRestore(context.Background(), stage); !errors.Is(e, ErrRecoveryRequired) {
				t.Fatalf("uncertain rollback not recovery-required: %v", e)
			}
			if n.active || n.released {
				t.Fatal("failed rollback credited")
			}
			entries, e := readPool(n.workspace)
			if e != nil || !entries[n.claim.ID].ActivationIntent || entries[n.claim.ID].Released {
				t.Fatal("recovery boundary lost")
			}
			// Restore only the fake observation so test cleanup can release its fixture.
			l := k.links[""][n.net.outer]
			l.Alias = "agents-cloud:" + n.claim.ID
			k.links[""][n.net.outer] = l
			n.net.executor = k.run
			if e = n.Close(context.Background()); e != nil {
				t.Fatal(e)
			}
		})
	}
}
