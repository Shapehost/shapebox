//go:build linux

package hostruntime

// N3 (owner decision 2026-12-05): the interrupted-create safety rules
// of interrupted_create_n3.go on the LNX-01 create family's fake kernel side
// (persistent_create_interrupt_linux_test.go). Each option is proven on its
// own by toggling n3Rules, then the decided set as a whole.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func withN3Rules(t *testing.T, r interruptedCreateRules) {
	t.Helper()
	saved := n3Rules
	n3Rules = r
	t.Cleanup(func() { n3Rules = saved })
}

type n3Stats struct {
	ops, converged, discarded int
	windows, attributed       map[string]int
	violations                []string
}

// n3EveryStep kills a create before each of its durable operations, then
// runs restart recovery (createInterrupt.restart) on what is left.
func n3EveryStep(t *testing.T, restricted, evidence bool) n3Stats {
	t.Helper()
	x := newCreateInterrupt(t, restricted, true)
	var extra []string
	x.extra = &extra
	var ops []durableOp
	durableHook = func(op durableOp) error {
		if !op.Done {
			ops = append(ops, op)
		}
		return nil
	}
	_, err := x.attempt(true)
	durableHook = nil
	if err != nil || len(extra) != 0 {
		t.Fatal(err, extra)
	}
	s := n3Stats{ops: len(ops), windows: map[string]int{}, attributed: map[string]int{}}
	for i := range ops {
		y := newCreateInterrupt(t, restricted, true)
		y.evidence = evidence
		var extra []string
		y.extra = &extra
		n := 0
		durableHook = func(op durableOp) error {
			if op.Done {
				return nil
			}
			n++
			if n-1 == i {
				return errHJAbort
			}
			return nil
		}
		_, err := y.attempt(true)
		durableHook = nil
		if err == nil {
			t.Fatalf("abort before %s not reached", ops[i].Label)
		}
		if _, err = y.restart(); err == nil {
			s.converged++
		}
		for w, c := range y.refused {
			s.windows[w] += c
		}
		for a, c := range y.attributed {
			s.attributed[a] += c
		}
		s.discarded += y.discarded
		for _, v := range extra {
			s.violations = append(s.violations, fmt.Sprintf("kill before #%d %s %s: %s", i, ops[i].Kind, ops[i].Label, v))
		}
	}
	return s
}

// TestN3OptionsEachStepConverge proves each N3 option on its own and the
// recommended set, against the pre-N3 behaviour, at every kill point.
func TestN3OptionsEachStepConverge(t *testing.T) {
	for _, c := range []struct {
		name     string
		rules    interruptedCreateRules
		evidence bool
	}{
		{"recommended", interruptedCreateRules{true, true, true}, false},
		{"a-only", interruptedCreateRules{true, false, true}, false},
		{"b-only", interruptedCreateRules{false, true, true}, true},
		{"none", interruptedCreateRules{false, false, false}, false},
	} {
		for _, restricted := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/restricted=%v", c.name, restricted), func(t *testing.T) {
				withN3Rules(t, c.rules)
				s := n3EveryStep(t, restricted, c.evidence)
				t.Logf("%d kill points: %d converged, refused %v, attributed %v, discarded %d", s.ops, s.converged, s.windows, s.attributed, s.discarded)
				if len(s.violations) != 0 {
					t.Fatal(strings.Join(s.violations, "\n"))
				}
				if c.name == "none" {
					// Pre-N3: both windows refuse and fence the host.
					if s.windows["unpinned-kernel-objects"] == 0 || s.windows["poisoned-start-intent"] == 0 || len(s.attributed) != 0 || s.discarded != 0 {
						t.Fatal("the pre-N3 windows were not reached or not refused")
					}
					return
				}
				// A zero-length route or started record stays refused (N3
				// keeps them); nothing else may refuse.
				if s.converged+s.windows["poisoned-lifecycle-record"] != s.ops || len(s.windows) > 1 || (len(s.windows) == 1 && s.windows["poisoned-lifecycle-record"] == 0) {
					t.Fatalf("%d of %d kill points converged; refusals %v", s.converged, s.ops, s.windows)
				}
				if s.discarded == 0 {
					t.Fatal("LNX-19: no zero-length start intent was discarded")
				}
				want := AttributionKernelIntent
				if c.evidence {
					want = AttributionOperatorEvidence
				}
				if s.attributed[want] == 0 || len(s.attributed) != 1 {
					t.Fatalf("LNX-18: attributions %v, want only %s", s.attributed, want)
				}
			})
		}
	}
}

// n3Window leaves a create killed before the first operation labelled
// label, with its helper dead. It returns the fixture and its manager.
func n3Window(t *testing.T, restricted bool, label string) (*createInterrupt, *PersistentManager) {
	t.Helper()
	x := newCreateInterrupt(t, restricted, true)
	var extra []string
	x.extra = &extra
	hit := false
	durableHook = func(op durableOp) error {
		if !op.Done && !hit && op.Label == label {
			hit = true
			return errHJAbort
		}
		return nil
	}
	_, err := x.attempt(true)
	durableHook = nil
	if err == nil || !hit {
		t.Fatalf("abort before %s not reached: %v", label, err)
	}
	if x.lock != nil {
		x.lock.Close()
		x.lock = nil
	}
	createInterruptStop(x.helper)
	_, m := x.in.open()
	return x, m
}

func (x *createInterrupt) request() RecoveryRequest {
	return RecoveryRequest{OperationID: x.in.Entry.OperationID, CommandSHA256: x.in.Entry.CommandSHA256, RecoveryID: strings.Repeat("e", 32)}
}

func (x *createInterrupt) recoverN3(m *PersistentManager) (RecoveryReceipt, error) {
	validate, cleanup, interrupted := createKernel(x.in.Kernel).proofs()
	return m.recoverStoppedWith(context.Background(), x.request(), validate, cleanup, interrupted)
}

// TestN3UnpinnedRecoveryCrashAtEachStep kills the LNX-18 recovery itself
// before each of its durable operations (the recovery intent, every kernel
// removal, the claim release, the receipt and the stopped publication), then
// runs restart recovery again: it must converge to every resource gone.
func TestN3UnpinnedRecoveryCrashAtEachStep(t *testing.T) {
	for _, c := range []struct {
		name       string
		restricted bool
		label      string
		evidence   bool
	}{
		{"restricted-before-cgroup", true, "kernel:cgroup-create", false},
		{"restricted-before-prepared", true, "ownership:" + strings.Repeat("c", 32) + ".prepared.json", false},
		{"isolated-before-prepared", false, "ownership:" + strings.Repeat("c", 32) + ".prepared.json", false},
		{"evidence-restricted-before-cgroup", true, "kernel:cgroup-create", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.evidence {
				withN3Rules(t, interruptedCreateRules{false, true, true})
			}
			x, m := n3Window(t, c.restricted, c.label)
			if c.evidence {
				if e := x.writeEvidence(); e != nil {
					t.Fatal(e)
				}
			}
			var ops []durableOp
			durableHook = func(op durableOp) error {
				if !op.Done {
					ops = append(ops, op)
				}
				return nil
			}
			receipt, err := x.recoverN3(m)
			durableHook = nil
			if err != nil || receipt.Attribution == "" {
				t.Fatal("uninterrupted recovery", err, receipt.Attribution)
			}
			labels := map[string]bool{}
			for _, op := range ops {
				labels[op.Label] = true
			}
			id := x.in.Entry.OperationID
			for _, want := range []string{"ownership:" + id + ".intent.json", "ownership:" + id + ".receipt.json", "exclusive:" + id + ".stopped.json", "kernel:unpinned-netns"} {
				if !labels[want] {
					t.Fatalf("recovery did not report %s", want)
				}
			}
			if c.restricted && (!labels["kernel:unpinned-veth"] || !labels["kernel:unpinned-release"]) {
				t.Fatal("restricted recovery did not remove the veth and release the claim through the seam")
			}
			for i := range ops {
				y, m := n3Window(t, c.restricted, c.label)
				y.evidence = c.evidence
				var extra []string
				y.extra = &extra
				if c.evidence {
					if e := y.writeEvidence(); e != nil {
						t.Fatal(e)
					}
				}
				n := 0
				durableHook = func(op durableOp) error {
					if op.Done {
						return nil
					}
					n++
					if n-1 == i {
						return errHJAbort
					}
					return nil
				}
				_, err := y.recoverN3(m)
				durableHook = nil
				if err == nil {
					t.Fatalf("abort before recovery op #%d %s not reached", i, ops[i].Label)
				}
				// The replay uses the same reviewed record (evidence mode).
				if _, err = y.restart(); err != nil || len(extra) != 0 {
					t.Fatalf("recovery killed before #%d %s %s did not converge: %v %v", i, ops[i].Kind, ops[i].Label, err, extra)
				}
			}
		})
	}
}

func n3RewriteOwnership(t *testing.T, m *PersistentManager, name string, value any) {
	t.Helper()
	path := filepath.Join(m.p.Workspace, "persistent-ownership", name)
	raw, e := json.Marshal(value)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Remove(path); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
}

func n3KernelIntent(t *testing.T, m *PersistentManager, id string) CreateKernelIntent {
	t.Helper()
	var k CreateKernelIntent
	raw, e := os.ReadFile(filepath.Join(m.p.Workspace, "persistent-ownership", id+createKernelIntentSuffix))
	if e != nil || json.Unmarshal(raw, &k) != nil {
		t.Fatal("kernel intent", e)
	}
	return k
}

// n3RequireUntouched: a refused recovery wrote no recovery intent and left
// every kernel object in place.
func n3RequireUntouched(t *testing.T, x *createInterrupt, m *PersistentManager, before []string) {
	t.Helper()
	if open, e := tenantNetworkOpenRecoveries(m.p.Workspace); e != nil || len(open) != 0 {
		t.Fatal("a refused recovery wrote its intent", open, e)
	}
	if after := createKernel(x.in.Kernel).objects(x.in.Entry.OperationID); fmt.Sprint(after) != fmt.Sprint(before) {
		t.Fatalf("a refused recovery changed the kernel objects: %v -> %v", before, after)
	}
}

// TestN3KernelIntentBindsTheWindow: option (a) acts only on a kernel intent
// that names this request, profile, network mode and a dead helper on this
// boot, and only on a claim that helper wrote.
func TestN3KernelIntentBindsTheWindow(t *testing.T) {
	label := "kernel:cgroup-create"
	other := strings.Repeat("9", 64)
	for _, c := range []struct {
		name   string
		mutate func(*testing.T, *createInterrupt, *PersistentManager, *CreateKernelIntent)
	}{
		{"command", func(_ *testing.T, _ *createInterrupt, _ *PersistentManager, k *CreateKernelIntent) {
			k.CommandSHA256 = other
		}},
		{"profile", func(_ *testing.T, _ *createInterrupt, _ *PersistentManager, k *CreateKernelIntent) {
			k.ProfileSHA256 = other
		}},
		{"network-mode", func(_ *testing.T, _ *createInterrupt, _ *PersistentManager, k *CreateKernelIntent) {
			k.NetworkMode = "isolated_no_nic"
		}},
		{"before-start", func(_ *testing.T, _ *createInterrupt, _ *PersistentManager, k *CreateKernelIntent) {
			k.IntendedAtUTC = k.IntendedAtUTC.Add(-time.Hour)
		}},
		{"other-boot", func(_ *testing.T, _ *createInterrupt, _ *PersistentManager, k *CreateKernelIntent) {
			k.BootID = "00000000-0000-4000-8000-000000000000"
		}},
		{"live-helper", func(t *testing.T, _ *createInterrupt, _ *PersistentManager, k *CreateKernelIntent) {
			live := createInterruptSleeper(t)
			identity, e := ownershipProcess(live.Process.Pid)
			if e != nil {
				t.Fatal(e)
			}
			k.Helper = identity
		}},
		{"claim-of-another-helper", func(t *testing.T, x *createInterrupt, _ *PersistentManager, _ *CreateKernelIntent) {
			id := x.in.Entry.OperationID
			k := createKernel(x.in.Kernel)
			if e := os.WriteFile(k.claim(id), []byte(`{"version":1,"id":"`+id+`","owner":"`+other+`"}`), 0600); e != nil {
				t.Fatal(e)
			}
		}},
		{"rule-a-off", func(t *testing.T, _ *createInterrupt, _ *PersistentManager, _ *CreateKernelIntent) {
			withN3Rules(t, interruptedCreateRules{false, true, true})
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			x, m := n3Window(t, true, label)
			id := x.in.Entry.OperationID
			k := n3KernelIntent(t, m, id)
			c.mutate(t, x, m, &k)
			n3RewriteOwnership(t, m, id+createKernelIntentSuffix, k)
			before := createKernel(x.in.Kernel).objects(id)
			if len(before) == 0 {
				t.Fatal("no window objects")
			}
			if _, err := x.recoverN3(m); err == nil {
				t.Fatal("recovery accepted a kernel intent that does not bind the window")
			}
			n3RequireUntouched(t, x, m, before)
		})
	}
	t.Run("prepared-with-foreign-kernel-intent", func(t *testing.T) {
		x, m := n3Window(t, false, "kernel:spawn")
		id := x.in.Entry.OperationID
		k := n3KernelIntent(t, m, id)
		k.Helper.StartTicks++
		n3RewriteOwnership(t, m, id+createKernelIntentSuffix, k)
		if _, err := x.recoverN3(m); err == nil {
			t.Fatal("a prepared start recovered over a kernel intent of another helper")
		}
	})
	t.Run("valid", func(t *testing.T) {
		x, m := n3Window(t, true, label)
		receipt, err := x.recoverN3(m)
		if err != nil || !receipt.Valid() || receipt.Attribution != AttributionKernelIntent || receipt.PreparedSHA256 != "" {
			t.Fatal(err, receipt.Attribution)
		}
		k := n3KernelIntent(t, m, x.in.Entry.OperationID)
		if hash, _ := k.SHA256(); receipt.AttributionSHA256 != hash {
			t.Fatal("receipt does not bind the kernel intent")
		}
		// The replay binds the same attribution: a changed rule refuses.
		withN3Rules(t, interruptedCreateRules{false, true, true})
		if _, err = x.recoverN3(m); err == nil {
			t.Fatal("replay without rule (a) accepted the kernel intent")
		}
	})
}

// TestN3EvidenceRecord pins option (b)'s record: its reader refuses any
// unsafe inode or grammar, and validFor binds the request, host and boot.
func TestN3EvidenceRecord(t *testing.T) {
	requireRoot(t, "the evidence record is root-owned")
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	saved := unpinnedEvidenceDir
	unpinnedEvidenceDir = dir
	t.Cleanup(func() { unpinnedEvidenceDir = saved })
	id := strings.Repeat("c", 32)
	r := RecoveryRequest{OperationID: id, CommandSHA256: strings.Repeat("d", 64), RecoveryID: strings.Repeat("e", 32)}
	boot := "01234567-89ab-cdef-0123-456789abcdef"
	good := UnpinnedCreateEvidence{Version: 1, Scope: "lnx18_unpinned_create_evidence", OperationID: id, CommandSHA256: r.CommandSHA256, Hostname: "lab02", BootID: boot, NoForeignObjects: true, Reviewer: "reviewer", Ticket: "T-1", Namespace: &ObjectIdentity{1, 2}}
	if !good.validFor(r, "lab02", boot) {
		t.Fatal("valid record refused")
	}
	for name, mutate := range map[string]func(*UnpinnedCreateEvidence){
		"version":    func(v *UnpinnedCreateEvidence) { v.Version = 2 },
		"scope":      func(v *UnpinnedCreateEvidence) { v.Scope = "other" },
		"operation":  func(v *UnpinnedCreateEvidence) { v.OperationID = strings.Repeat("a", 32) },
		"command":    func(v *UnpinnedCreateEvidence) { v.CommandSHA256 = strings.Repeat("a", 64) },
		"hostname":   func(v *UnpinnedCreateEvidence) { v.Hostname = "lab03" },
		"boot":       func(v *UnpinnedCreateEvidence) { v.BootID = "00000000-0000-4000-8000-000000000000" },
		"attest":     func(v *UnpinnedCreateEvidence) { v.NoForeignObjects = false },
		"reviewer":   func(v *UnpinnedCreateEvidence) { v.Reviewer = "" },
		"ticket":     func(v *UnpinnedCreateEvidence) { v.Ticket = "T\n1" },
		"long":       func(v *UnpinnedCreateEvidence) { v.Reviewer = strings.Repeat("r", 129) },
		"identity":   func(v *UnpinnedCreateEvidence) { v.Cgroup = &ObjectIdentity{} },
		"link-index": func(v *UnpinnedCreateEvidence) { v.HostLinkIndex = -1 },
		"handle":     func(v *UnpinnedCreateEvidence) { v.HostTableHandle = -1 },
	} {
		v := good
		mutate(&v)
		if v.validFor(r, "lab02", boot) {
			t.Errorf("%s: invalid record accepted", name)
		}
	}
	path := filepath.Join(dir, id+".json")
	raw, _ := json.Marshal(good)
	write := func(data []byte, mode os.FileMode) {
		t.Helper()
		_ = os.Remove(path)
		if e := os.WriteFile(path, data, mode); e != nil {
			t.Fatal(e)
		}
		if e := os.Chmod(path, mode); e != nil {
			t.Fatal(e)
		}
	}
	if _, _, found, e := readUnpinnedEvidence(id); found || e != nil {
		t.Fatal("absent record", found, e)
	}
	write(raw, 0600)
	if v, got, found, e := readUnpinnedEvidence(id); !found || e != nil || string(got) != string(raw) || v.Reviewer != "reviewer" {
		t.Fatal("valid record", found, e)
	}
	for name, data := range map[string][]byte{
		"unknown-field": []byte(strings.Replace(string(raw), `"version"`, `"extra":1,"version"`, 1)),
		"trailing":      append(append([]byte{}, raw...), []byte(`{}`)...),
		"empty":         {},
		"oversize":      []byte(`{"reviewer":"` + strings.Repeat("r", unpinnedEvidenceLimit) + `"}`),
	} {
		write(data, 0600)
		if _, _, _, e := readUnpinnedEvidence(id); e == nil {
			t.Errorf("%s accepted", name)
		}
	}
	write(raw, 0644)
	if _, _, _, e := readUnpinnedEvidence(id); e == nil {
		t.Error("mode 0644 accepted")
	}
	write(raw, 0600)
	if e := os.Link(path, path+".link"); e != nil {
		t.Fatal(e)
	}
	if _, _, _, e := readUnpinnedEvidence(id); e == nil {
		t.Error("hard-linked record accepted")
	}
	_ = os.Remove(path + ".link")
	_ = os.Remove(path)
	target := filepath.Join(t.TempDir(), "target.json")
	if e := os.WriteFile(target, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(target, path); e != nil {
		t.Fatal(e)
	}
	if _, _, _, e := readUnpinnedEvidence(id); e == nil {
		t.Error("symlinked record accepted")
	}
	_ = os.Remove(path)
	write(raw, 0600)
	if e := os.Chmod(dir, 0755); e != nil {
		t.Fatal(e)
	}
	if _, _, _, e := readUnpinnedEvidence(id); e == nil {
		t.Error("record in a 0755 directory accepted")
	}
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	if _, _, _, e := readUnpinnedEvidence("../" + id[3:]); !errors.Is(e, ErrInvalid) {
		t.Error("invalid operation id accepted", e)
	}
}

// TestN3EvidenceMustMatchTheWindow: option (b) removes exactly the objects
// the reviewer recorded; any difference refuses with nothing removed.
func TestN3EvidenceMustMatchTheWindow(t *testing.T) {
	for _, c := range []struct {
		name   string
		mutate func(*UnpinnedCreateEvidence)
	}{
		{"namespace-identity", func(v *UnpinnedCreateEvidence) { v.Namespace.Inode++ }},
		{"namespace-omitted", func(v *UnpinnedCreateEvidence) { v.Namespace = nil }},
		{"no-attestation", func(v *UnpinnedCreateEvidence) { v.NoForeignObjects = false }},
		{"other-boot", func(v *UnpinnedCreateEvidence) { v.BootID = "00000000-0000-4000-8000-000000000000" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			withN3Rules(t, interruptedCreateRules{false, true, true})
			x, m := n3Window(t, true, "kernel:cgroup-create")
			if e := x.writeEvidence(); e != nil {
				t.Fatal(e)
			}
			id := x.in.Entry.OperationID
			path := filepath.Join(unpinnedEvidenceDir, id+".json")
			var v UnpinnedCreateEvidence
			raw, e := os.ReadFile(path)
			if e != nil || json.Unmarshal(raw, &v) != nil || v.Namespace == nil {
				t.Fatal("evidence", e)
			}
			c.mutate(&v)
			raw, _ = json.Marshal(v)
			if e = os.WriteFile(path, raw, 0600); e != nil {
				t.Fatal(e)
			}
			before := createKernel(x.in.Kernel).objects(id)
			if _, err := x.recoverN3(m); err == nil {
				t.Fatal("recovery accepted evidence that does not match the window")
			}
			n3RequireUntouched(t, x, m, before)
		})
	}
	t.Run("rule-b-off", func(t *testing.T) {
		withN3Rules(t, interruptedCreateRules{false, false, true})
		x, m := n3Window(t, true, "kernel:cgroup-create")
		if e := x.writeEvidence(); e != nil {
			t.Fatal(e)
		}
		before := createKernel(x.in.Kernel).objects(x.in.Entry.OperationID)
		if _, err := x.recoverN3(m); err == nil {
			t.Fatal("evidence accepted with rule (b) off")
		}
		n3RequireUntouched(t, x, m, before)
	})
	t.Run("live-claim-writer", func(t *testing.T) {
		withN3Rules(t, interruptedCreateRules{false, true, true})
		x, m := n3Window(t, true, "kernel:cgroup-create")
		id := x.in.Entry.OperationID
		k := createKernel(x.in.Kernel)
		// The claim's writer is a live process (this test).
		self, e := ownershipProcess(os.Getpid())
		if e != nil {
			t.Fatal(e)
		}
		boot, _ := n3BootID()
		if e = os.WriteFile(k.claim(id), []byte(`{"version":1,"id":"`+id+`","owner":"`+helperPoolOwner(boot, self)+`"}`), 0600); e != nil {
			t.Fatal(e)
		}
		if e = x.writeEvidence(); e != nil {
			t.Fatal(e)
		}
		before := k.objects(id)
		if _, err := x.recoverN3(m); err == nil {
			t.Fatal("evidence recovery removed a claim whose writer is alive")
		}
		n3RequireUntouched(t, x, m, before)
	})
}

// n3EmptyIntent leaves a create killed after its start intent was created and
// before its bytes were written: the zero-length form of LNX-19.
// n3WriteUnder writes workspace/family/name (0600, family 0700); nil data
// makes name a directory.
func n3WriteUnder(t *testing.T, workspace, family, name string, data []byte) {
	t.Helper()
	dir := filepath.Join(workspace, family)
	if e := os.MkdirAll(dir, 0700); e != nil {
		t.Fatal(e)
	}
	if data == nil {
		if e := os.Mkdir(filepath.Join(dir, name), 0700); e != nil {
			t.Fatal(e)
		}
		return
	}
	if e := os.WriteFile(filepath.Join(dir, name), data, 0600); e != nil {
		t.Fatal(e)
	}
}

func n3EmptyIntent(t *testing.T) (*createInterrupt, *PersistentManager) {
	t.Helper()
	x := newCreateInterrupt(t, true, true)
	var extra []string
	x.extra = &extra
	label := "exclusive:" + x.in.Entry.OperationID + ".intent.json"
	hit := false
	durableHook = func(op durableOp) error {
		if !op.Done && !hit && op.Kind == "write" && op.Label == label {
			hit = true
			return errHJAbort
		}
		return nil
	}
	_, err := x.attempt(true)
	durableHook = nil
	if err == nil || !hit {
		t.Fatal("zero-length intent not reached", err)
	}
	createInterruptStop(x.helper)
	_, m := x.in.open()
	if st, e := os.Lstat(filepath.Join(m.p.Workspace, "persistent", x.in.Entry.OperationID+".intent.json")); e != nil || st.Size() != 0 {
		t.Fatal("intent is not zero-length", e)
	}
	return x, m
}

// TestN3DiscardEmptyStartIntent: the LNX-19 rule discards only a zero-length
// start intent with nothing else of its operation; the retry then completes.
func TestN3DiscardEmptyStartIntent(t *testing.T) {
	t.Run("discard-then-retry", func(t *testing.T) {
		x, m := n3EmptyIntent(t)
		f, _ := x.in.open()
		entries, e := f.entries()
		if e != nil {
			t.Fatal(e)
		}
		if _, _, e = f.usage(entries); e == nil {
			t.Fatal("a zero-length intent left admission open")
		}
		if _, err := x.recoverN3(m); !errors.Is(err, ErrStartIntentDiscarded) {
			t.Fatal("not discarded", err)
		}
		if _, e = os.Lstat(filepath.Join(m.p.Workspace, "persistent", x.in.Entry.OperationID+".intent.json")); !os.IsNotExist(e) {
			t.Fatal("intent still present", e)
		}
		if active, retained, e := f.usage(entries); e != nil || active != 1 || retained != 1 {
			t.Fatal("route not reserved after the discard", active, retained, e)
		}
		if _, e = m.Inspect(context.Background(), x.in.Entry.OperationID); !errors.Is(e, ErrNotFound) {
			t.Fatal("discarded start is not absent", e)
		}
		var extra []string
		x.extra = &extra
		if _, e = x.restart(); e != nil || len(extra) != 0 {
			t.Fatal("retry after the discard", e, extra)
		}
		if !x.live {
			t.Fatal("the retry did not complete the create")
		}
	})
	for _, label := range []string{"unlink", "dirfsync"} {
		t.Run("crash-at-"+label, func(t *testing.T) {
			x, m := n3EmptyIntent(t)
			hit := false
			durableHook = func(op durableOp) error {
				if !op.Done && !hit && op.Kind == label && strings.HasPrefix(op.Label, "lnx19-discard:") {
					hit = true
					return errHJAbort
				}
				return nil
			}
			_, err := x.recoverN3(m)
			durableHook = nil
			if err == nil || errors.Is(err, ErrStartIntentDiscarded) || !hit {
				t.Fatal("discard not interrupted", err, hit)
			}
			var extra []string
			x.extra = &extra
			if _, e := x.restart(); e != nil || len(extra) != 0 || !x.live {
				t.Fatal("restart after an interrupted discard", e, extra)
			}
		})
	}
	id := strings.Repeat("c", 32)
	for _, c := range []struct {
		name  string
		setup func(*testing.T, *createInterrupt, *PersistentManager)
	}{
		{"rule-off", func(t *testing.T, _ *createInterrupt, _ *PersistentManager) {
			withN3Rules(t, interruptedCreateRules{true, true, false})
		}},
		{"retained-disks", func(t *testing.T, _ *createInterrupt, m *PersistentManager) {
			if e := os.MkdirAll(filepath.Join(m.p.Workspace, "persistent-disks", id), 0700); e != nil {
				t.Fatal(e)
			}
		}},
		{"kernel-intent", func(t *testing.T, _ *createInterrupt, m *PersistentManager) {
			if e := os.MkdirAll(filepath.Join(m.p.Workspace, "persistent-ownership"), 0700); e != nil {
				t.Fatal(e)
			}
			if e := os.WriteFile(filepath.Join(m.p.Workspace, "persistent-ownership", id+createKernelIntentSuffix), nil, 0600); e != nil {
				t.Fatal(e)
			}
		}},
		{"started-record", func(t *testing.T, _ *createInterrupt, m *PersistentManager) {
			if e := os.WriteFile(filepath.Join(m.p.Workspace, "persistent", id+".started.json"), nil, 0600); e != nil {
				t.Fatal(e)
			}
		}},
		{"recovery-intent", func(t *testing.T, _ *createInterrupt, m *PersistentManager) {
			if e := os.MkdirAll(filepath.Join(m.p.Workspace, "persistent-recovery"), 0700); e != nil {
				t.Fatal(e)
			}
			if e := os.WriteFile(filepath.Join(m.p.Workspace, "persistent-recovery", id+".intent.json"), []byte("{}"), 0600); e != nil {
				t.Fatal(e)
			}
		}},
		{"checkpoint-record", func(t *testing.T, _ *createInterrupt, m *PersistentManager) {
			if e := os.MkdirAll(filepath.Join(m.p.Workspace, "persistent-checkpoints"), 0700); e != nil {
				t.Fatal(e)
			}
			if e := os.WriteFile(filepath.Join(m.p.Workspace, "persistent-checkpoints", id+".suspend-intent.json"), []byte("{}"), 0600); e != nil {
				t.Fatal(e)
			}
		}},
		{"kernel-object", func(t *testing.T, x *createInterrupt, _ *PersistentManager) {
			if e := createWrite(createKernel(x.in.Kernel).netns(id), []byte("netns"), 0600, 0, 0); e != nil {
				t.Fatal(e)
			}
		}},
		// Families the scan covers without naming them: every directory
		// under the workspace root, and the owner-root restore markers.
		{"unspawned-record", func(t *testing.T, _ *createInterrupt, m *PersistentManager) {
			n3WriteUnder(t, m.p.Workspace, "persistent-ownership", id+unspawnedSuffix, []byte("{}"))
		}},
		{"deletion-receipt", func(t *testing.T, _ *createInterrupt, m *PersistentManager) {
			n3WriteUnder(t, m.p.Workspace, persistentDeletionFamily, id+".receipt.json", []byte("{}"))
		}},
		{"guest-file-record", func(t *testing.T, _ *createInterrupt, m *PersistentManager) {
			n3WriteUnder(t, m.p.Workspace, guestFileFamily, "x-"+id+".json", []byte("{}"))
		}},
		{"network-released", func(t *testing.T, _ *createInterrupt, m *PersistentManager) {
			n3WriteUnder(t, m.p.Workspace, tenantNetworkReleasedFamily, id+".json", []byte("{}"))
		}},
		{"unknown-family", func(t *testing.T, _ *createInterrupt, m *PersistentManager) {
			n3WriteUnder(t, m.p.Workspace, "some-future-family", id, nil)
		}},
		{"root-entry", func(t *testing.T, _ *createInterrupt, m *PersistentManager) {
			if e := os.WriteFile(filepath.Join(m.p.Workspace, id+".json"), []byte("{}"), 0600); e != nil {
				t.Fatal(e)
			}
		}},
		{"restore-marker", func(t *testing.T, _ *createInterrupt, m *PersistentManager) {
			if e := os.WriteFile(filepath.Join(m.p.Workspace, restoreMarkerName), []byte(`{"operation_id":"`+id+`"}`), 0600); e != nil {
				t.Fatal(e)
			}
		}},
		{"family-symlink", func(t *testing.T, _ *createInterrupt, m *PersistentManager) {
			// A family exchanged with a symlink is never followed (SEC-86):
			// the scan refuses instead of reading the target.
			target := t.TempDir()
			if e := os.Symlink(target, filepath.Join(m.p.Workspace, "persistent-guest-files-link")); e != nil {
				t.Fatal(e)
			}
		}},
		{"other-intent-name", func(t *testing.T, _ *createInterrupt, m *PersistentManager) {
			// Only persistent/<id>.intent.json is exempt, not the same leaf
			// in another family.
			n3WriteUnder(t, m.p.Workspace, "persistent-lineage", id+".intent.json", []byte("{}"))
		}},
		{"mode-0644", func(t *testing.T, _ *createInterrupt, m *PersistentManager) {
			if e := os.Chmod(filepath.Join(m.p.Workspace, "persistent", id+".intent.json"), 0644); e != nil {
				t.Fatal(e)
			}
		}},
		{"hard-link", func(t *testing.T, _ *createInterrupt, m *PersistentManager) {
			path := filepath.Join(m.p.Workspace, "persistent", id+".intent.json")
			if e := os.Link(path, filepath.Join(t.TempDir(), "alias")); e != nil {
				t.Skip("cross-device link", e)
			}
		}},
	} {
		t.Run("refuse-"+c.name, func(t *testing.T) {
			x, m := n3EmptyIntent(t)
			c.setup(t, x, m)
			if _, err := x.recoverN3(m); err == nil || errors.Is(err, ErrStartIntentDiscarded) {
				t.Fatal("zero-length intent discarded beside other evidence", err)
			}
			if st, e := os.Lstat(filepath.Join(m.p.Workspace, "persistent", id+".intent.json")); e != nil || st.Size() != 0 {
				t.Fatal("a refused discard changed the intent", e)
			}
		})
	}
	t.Run("unrelated-records-do-not-block", func(t *testing.T) {
		// Other operations' records in every family, and a restore marker
		// naming another operation, leave the rule applicable.
		x, m := n3EmptyIntent(t)
		other := strings.Repeat("d", 32)
		n3WriteUnder(t, m.p.Workspace, "persistent-ownership", other+unspawnedSuffix, []byte("{}"))
		n3WriteUnder(t, m.p.Workspace, persistentDeletionFamily, other+".receipt.json", []byte("{}"))
		n3WriteUnder(t, m.p.Workspace, "some-future-family", other, nil)
		if e := os.WriteFile(filepath.Join(m.p.Workspace, restoreMarkerName), []byte(`{"operation_id":"`+other+`"}`), 0600); e != nil {
			t.Fatal(e)
		}
		if e := emptyStartIntentAlone(m.p.Workspace, x.in.Entry.OperationID); e != nil {
			t.Fatal("unrelated records refused the rule", e)
		}
		if e := emptyStartIntentAlone(m.p.Workspace, other); e == nil {
			t.Fatal("the other operation's own records did not refuse")
		}
	})
	t.Run("refuse-restart-lineage", func(t *testing.T) {
		x, m := n3EmptyIntent(t)
		previous := strings.Repeat("a", 32)
		seal := retainedDiskSeal{SHA256: strings.Repeat("1", 64), Bytes: 1}
		r := restartRecord{Version: 1, Scope: "persistent_linux_restart", Spec: RestartSpec{OperationID: id, CommandSHA256: x.in.Entry.CommandSHA256, PreviousOperationID: previous, PreviousCommandSHA256: strings.Repeat("2", 64), DiskOwnerOperationID: previous, Generation: 2}, ProfileSHA256: profileHash(m.p), Root: seal, Data: seal, PreparedAt: time.Now().UTC()}
		if e := writeRestartPhase(m.p.Workspace, id+".intent.json", r); e != nil {
			t.Fatal(e)
		}
		if lineage, e := readRestartLineage(m.p.Workspace); e != nil {
			t.Fatal("fixture lineage", e)
		} else if _, ok := lineage.Records[id]; !ok {
			t.Fatal("fixture lineage missing")
		}
		if _, err := x.recoverN3(m); err == nil || errors.Is(err, ErrStartIntentDiscarded) {
			t.Fatal("a restart's zero-length intent discarded as a create's", err)
		}
	})
	t.Run("refuse-substituted-intent", func(t *testing.T) {
		// The intent is replaced by another zero-length inode after the
		// proofs: the re-check before the unlink refuses.
		x, m := n3EmptyIntent(t)
		validate, cleanup, interrupted := createKernel(x.in.Kernel).proofs()
		absent := interrupted.absent
		path := filepath.Join(m.p.Workspace, "persistent", id+".intent.json")
		interrupted.absent = func(ctx context.Context, p Profile, op string) error {
			if e := os.Rename(path, path+".old"); e != nil {
				return e
			}
			if e := os.WriteFile(path, nil, 0600); e != nil {
				return e
			}
			return absent(ctx, p, op)
		}
		if _, err := m.recoverStoppedWith(context.Background(), x.request(), validate, cleanup, interrupted); err == nil || errors.Is(err, ErrStartIntentDiscarded) {
			t.Fatal("substituted intent discarded", err)
		}
		if _, e := os.Lstat(path); e != nil {
			t.Fatal("substituted intent unlinked", e)
		}
	})
	t.Run("started-record-stays-refused", func(t *testing.T) {
		x := newCreateInterrupt(t, false, true)
		var extra []string
		x.extra = &extra
		label := "exclusive:" + x.in.Entry.OperationID + ".started.json"
		hit := false
		durableHook = func(op durableOp) error {
			if !op.Done && !hit && op.Kind == "write" && op.Label == label {
				hit = true
				return errHJAbort
			}
			return nil
		}
		_, err := x.attempt(true)
		durableHook = nil
		if err == nil || !hit {
			t.Fatal("zero-length started record not reached", err)
		}
		if _, err = x.restart(); err == nil || x.refused["poisoned-lifecycle-record"] != 1 || x.discarded != 0 {
			t.Fatal("a zero-length started record was repaired", err, x.refused)
		}
		_, m := x.in.open()
		if st, e := os.Lstat(filepath.Join(m.p.Workspace, "persistent", x.in.Entry.OperationID+".intent.json")); e != nil || st.Size() == 0 {
			t.Fatal("the committed start intent was touched", e)
		}
	})
}

// TestN3ReceiptAttribution: an attribution exists only on an interrupted
// create's receipt with no prepared record, and replay binds it.
func TestN3ReceiptAttribution(t *testing.T) {
	started := stoppedObservation(observationFixture())
	never := started
	never.GuestBootID = ""
	never.Evidence = Evidence{CleanupVerified: true}
	digest := strings.Repeat("1", 64)
	base := RecoveryReceipt{Version: 1, Scope: "persistent_linux_recovery", RecoveryRequest: RecoveryRequest{OperationID: started.OperationID, CommandSHA256: started.CommandSHA256, RecoveryID: strings.Repeat("e", 32)}, ProfileSHA256: started.ProfileSHA256, RecoveredAtUTC: *started.StoppedAt, CleanupVerified: true, DisksPreserved: true, Cause: RecoveryCauseInterruptedCreate, Status: never}
	for _, c := range []struct {
		prepared, kind, digest string
		cause                  string
		status                 PersistentStatus
		valid                  bool
	}{
		{"", AttributionKernelIntent, digest, RecoveryCauseInterruptedCreate, never, true},
		{"", AttributionOperatorEvidence, digest, RecoveryCauseInterruptedCreate, never, true},
		{"", "", "", RecoveryCauseInterruptedCreate, never, true},
		{"", AttributionKernelIntent, "", RecoveryCauseInterruptedCreate, never, false},
		{"", "", digest, RecoveryCauseInterruptedCreate, never, false},
		{"", "other", digest, RecoveryCauseInterruptedCreate, never, false},
		{digest, AttributionKernelIntent, digest, RecoveryCauseInterruptedCreate, never, false},
		{digest, AttributionKernelIntent, digest, "helper_owner_lost", started, false},
		{digest, "", "", "helper_owner_lost", started, true},
	} {
		r := base
		r.PreparedSHA256, r.Attribution, r.AttributionSHA256, r.Cause, r.Status = c.prepared, c.kind, c.digest, c.cause, c.status
		if r.Valid() != c.valid {
			t.Errorf("prepared=%q kind=%q digest=%q cause=%s: valid=%v", c.prepared, c.kind, c.digest, c.cause, r.Valid())
		}
	}
	intent := persistentRecoveryIntent{RecoveryRequest: base.RecoveryRequest, ProfileSHA256: base.ProfileSHA256, Attribution: AttributionKernelIntent, AttributionSHA256: digest}
	r := base
	r.Attribution, r.AttributionSHA256 = AttributionKernelIntent, digest
	start := never
	start.State, start.StoppedAt = "starting", nil
	start.Evidence = Evidence{}
	r.Status = interruptedStopped(start, r.RecoveredAtUTC)
	if !validInterruptedReceipt(r, intent, start) {
		t.Fatal("bound receipt refused")
	}
	for _, mutate := range []func(*persistentRecoveryIntent){
		func(i *persistentRecoveryIntent) { i.Attribution = AttributionOperatorEvidence },
		func(i *persistentRecoveryIntent) { i.AttributionSHA256 = strings.Repeat("2", 64) },
		func(i *persistentRecoveryIntent) { i.Attribution, i.AttributionSHA256 = "", "" },
	} {
		other := intent
		mutate(&other)
		if validInterruptedReceipt(r, other, start) {
			t.Error("receipt accepted for another attribution")
		}
	}
	// Older records keep their exact bytes: the fields are omitted when empty.
	raw, _ := json.Marshal(persistentRecoveryIntent{})
	if strings.Contains(string(raw), "attribution") {
		t.Fatal("empty attribution serialized")
	}
}

// TestN3CreateWindowChildrenHoldOwnerLock: a child started in a fresh
// create's window keeps the owner lock after the helper's own descriptor is
// gone, so recovery (which takes it without blocking) cannot run while an
// orphan of the window may still create an object (LNX-18 race).
func TestN3CreateWindowChildrenHoldOwnerLock(t *testing.T) {
	for _, c := range []struct {
		name  string
		rules interruptedCreateRules
		held  bool
	}{
		{"rule-a", interruptedCreateRules{true, true, true}, true},
		{"rule-a-off", interruptedCreateRules{false, true, true}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			withN3Rules(t, c.rules)
			ws := t.TempDir()
			if e := os.Chmod(ws, 0700); e != nil {
				t.Fatal(e)
			}
			lock, e := persistentLock(ws)
			if e != nil {
				t.Fatal(e)
			}
			ctx := withCreateWindowLock(context.Background(), lock)
			if _, e = networkCommand(ctx, "", "/bin/sh", "-c", "sleep 3 </dev/null >/dev/null 2>&1 &"); e != nil {
				t.Fatal(e)
			}
			lock.Close()
			again, e := persistentLock(ws)
			if c.held {
				if !errors.Is(e, ErrBusy) {
					t.Fatal("the orphan of the window does not hold the owner lock", e)
				}
				deadline := time.Now().Add(10 * time.Second)
				for errors.Is(e, ErrBusy) && time.Now().Before(deadline) {
					time.Sleep(100 * time.Millisecond)
					again, e = persistentLock(ws)
				}
			}
			if e != nil {
				t.Fatal("owner lock not free after the child exited", e)
			}
			again.Close()
		})
	}
	// Outside the window, the marker is cleared.
	ws := t.TempDir()
	lock, e := persistentLock(ws)
	if e != nil {
		t.Fatal(e)
	}
	defer lock.Close()
	cleared := context.WithValue(withCreateWindowLock(context.Background(), lock), createWindowLockKey{}, (*os.File)(nil))
	if createWindowLock(cleared) != nil {
		t.Fatal("cleared window still names the lock")
	}
}

// TestRecoveryUnpublishedStopNeedsItsReceipt: a zero-length stopped record is
// rebuilt only from this request's committed receipt; without it (or for
// another recovery identity) it stays refused.
func TestRecoveryUnpublishedStopNeedsItsReceipt(t *testing.T) {
	x, m := n3Window(t, false, "kernel:cgroup-create")
	if _, err := x.recoverN3(m); err != nil {
		t.Fatal(err)
	}
	id := x.in.Entry.OperationID
	stopped := filepath.Join(m.p.Workspace, "persistent", id+".stopped.json")
	if e := os.Truncate(stopped, 0); e != nil {
		t.Fatal(e)
	}
	other := x.request()
	other.RecoveryID = strings.Repeat("9", 32)
	validate, cleanup, interrupted := createKernel(x.in.Kernel).proofs()
	if _, err := m.recoverStoppedWith(context.Background(), other, validate, cleanup, interrupted); err == nil {
		t.Fatal("another recovery identity rebuilt the stopped record")
	}
	if st, e := os.Lstat(stopped); e != nil || st.Size() != 0 {
		t.Fatal("refused repair touched the record", e)
	}
	receipt := filepath.Join(m.p.Workspace, "persistent-recovery", id+".receipt.json")
	saved, e := os.ReadFile(receipt)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Remove(receipt); e != nil {
		t.Fatal(e)
	}
	if _, err := x.recoverN3(m); err == nil {
		t.Fatal("stopped record rebuilt without a committed receipt")
	}
	if e = os.WriteFile(receipt, saved, 0600); e != nil {
		t.Fatal(e)
	}
	r, err := x.recoverN3(m)
	if err != nil || !r.Valid() {
		t.Fatal("repair from the committed receipt", err)
	}
	if st, e := os.Lstat(stopped); e != nil || st.Size() == 0 {
		t.Fatal("stopped record not republished", e)
	}
}
