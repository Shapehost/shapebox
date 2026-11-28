//go:build linux

package serviceinstall

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

const heldTestID = "833f57058976630f998b5fa73aa01e71"

func heldTestNetwork() hostruntime.HeldPersistentNetwork {
	return hostruntime.HeldPersistentNetwork{ID: heldTestID, Namespace: "ac-persistent-" + heldTestID, Slot: 1, HostLink: "acpo833f570589", HostIfIndex: 9,
		HostAddress: "10.253.0.5/30", HostTable: "acpn_833f57058976", HostPolicySHA256: strings.Repeat("a", 64), NamespacePolicySHA256: strings.Repeat("b", 64), GuestRoute: "10.252.0.4/30 via 10.253.0.6"}
}

// heldPrepared is a prepared boot's record (forwardingTarget of a fixture
// with two default/ settings) and the live snapshot with the held
// allocation's host link added as the kernel adds a veth: its ifindex, and a
// copy of every default/ setting.
func heldPrepared() (record, live ForwardingSnapshot) {
	before := forwardingFixture()
	before.Values["default/rp_filter"] = 2
	before.Values["eth0/rp_filter"] = 2
	record = forwardingTarget(before)
	live = cloneSnapshot(record)
	live.Interfaces["acpo833f570589"] = 9
	for k, v := range record.Values {
		if s, ok := strings.CutPrefix(k, "default/"); ok {
			live.Values["acpo833f570589/"+s] = v
		}
	}
	return before, live
}

func cloneSnapshot(s ForwardingSnapshot) ForwardingSnapshot {
	out := s
	out.Interfaces, out.Values = map[string]int{}, map[string]int{}
	for k, v := range s.Interfaces {
		out.Interfaces[k] = v
	}
	for k, v := range s.Values {
		out.Values[k] = v
	}
	return out
}

// preparedJournal writes a completed preparation journal for before into a
// root-owned /run directory.
func preparedJournal(t *testing.T, before ForwardingSnapshot, sha string) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root-owned /run fixture required")
	}
	dir, e := os.MkdirTemp("/run", "agents-cloud-held-verify-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if e = os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	for name, v := range map[string]any{"intent.json": networkIntent{1, sha, before}, "complete.json": networkCompletion{1, sha, forwardingTarget(before)}} {
		b, _ := json.Marshal(v)
		if e = os.WriteFile(filepath.Join(dir, name), b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	return dir
}

func aliasOf(id string) func(string) (string, error) {
	return func(string) (string, error) { return "agents-cloud:" + id, nil }
}

// TestForwardingJournalNamesTheFirstDifference: the unmodified check refuses
// a live pool host link (M-C r2's refusal) and now names it; each kind of
// difference is named in a fixed order.
func TestForwardingJournalNamesTheFirstDifference(t *testing.T) {
	before, live := heldPrepared()
	sha := strings.Repeat("c", 64)
	dir := preparedJournal(t, before, sha)
	record := forwardingTarget(before)
	if e := verifyForwardingJournal(dir, sha, record); e != nil {
		t.Fatalf("the prepared record itself: %v", e)
	}
	e := verifyForwardingJournal(dir, sha, live)
	if !errors.Is(e, ErrRecoveryRequired) || !strings.Contains(e.Error(), "first at interface acpo833f570589 (ifindex 9), which is not in the record") {
		t.Fatalf("the live pool link: %v", e)
	}
	for _, c := range []struct {
		name string
		edit func(s *ForwardingSnapshot)
		want string
	}{
		{"boot", func(s *ForwardingSnapshot) { s.BootID = "00000000-0000-0000-0000-000000000009"; s.Interfaces["zz"] = 1 }, "first at boot_id"},
		{"kernel", func(s *ForwardingSnapshot) { s.Kernel = "6.8.0-150-generic" }, "first at kernel"},
		{"namespace", func(s *ForwardingSnapshot) { s.Namespace = "net:[2]" }, "first at network namespace"},
		{"an interface gone", func(s *ForwardingSnapshot) { delete(s.Interfaces, "eth0") }, "first at interface eth0 (ifindex 2 in the record), which is gone"},
		{"an ifindex changed", func(s *ForwardingSnapshot) { s.Interfaces["eth0"] = 3 }, "first at interface eth0, ifindex 3 (record 2)"},
		{"interfaces before values", func(s *ForwardingSnapshot) { s.Interfaces["b0"] = 7; s.Values["all/rp_filter"] = 0 }, "first at interface b0"},
		{"a value changed", func(s *ForwardingSnapshot) { s.Values["eth0/rp_filter"] = 1 }, "first at IPv4 setting eth0/rp_filter=1 (record 2)"},
		{"a value added", func(s *ForwardingSnapshot) { s.Values["eth0/proxy_arp"] = 0 }, "first at IPv4 setting eth0/proxy_arp=0, which is not in the record"},
		{"a value gone", func(s *ForwardingSnapshot) { delete(s.Values, "all/rp_filter") }, "first at IPv4 setting all/rp_filter (2 in the record), which is gone"},
	} {
		s := cloneSnapshot(record)
		c.edit(&s)
		if e := verifyForwardingJournal(dir, sha, s); !errors.Is(e, ErrRecoveryRequired) || !strings.Contains(e.Error(), c.want) {
			t.Errorf("%s: %v (want %q)", c.name, e, c.want)
		}
	}
	if d := forwardingDifference(record, cloneSnapshot(record)); d != "" {
		t.Fatalf("equal snapshots differ at %s", d)
	}
	// No named difference is not a pass: the comparison stays the strict
	// equality it was (a record without interfaces against an empty map).
	bare := ForwardingSnapshot{BootID: before.BootID, Kernel: before.Kernel, Namespace: before.Namespace,
		Values: map[string]int{"ip_forward": 0, "all/forwarding": 0, "default/forwarding": 0, "all/accept_redirects": 1}}
	bareDir := preparedJournal(t, bare, sha)
	now := forwardingTarget(bare)
	now.Interfaces = map[string]int{}
	if d := forwardingDifference(forwardingTarget(bare), now); d != "" {
		t.Fatalf("named %s", d)
	}
	if e := verifyForwardingJournal(bareDir, sha, now); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatalf("a snapshot not deeply equal to the record passed: %v", e)
	}
}

// TestForwardingExceptHeldAcceptsExactlyTheHeldLink: the held variant
// accepts the record plus exactly the held allocation's host link (its
// recorded ifindex and alias, its settings the default/ copy) and refuses
// every other difference, naming it; with no live link it has nothing to
// exempt and refuses, while the unmodified check passes.
func TestForwardingExceptHeldAcceptsExactlyTheHeldLink(t *testing.T) {
	before, live := heldPrepared()
	sha := strings.Repeat("c", 64)
	dir := preparedJournal(t, before, sha)
	h := heldTestNetwork()
	if e := verifyForwardingJournalExceptHeld(dir, sha, live, h, aliasOf(heldTestID)); e != nil {
		t.Fatalf("the exact held link: %v", e)
	}
	type tc struct {
		name  string
		edit  func(s *ForwardingSnapshot, h *hostruntime.HeldPersistentNetwork)
		alias string
		want  string
	}
	for _, c := range []tc{
		{"one extra interface", func(s *ForwardingSnapshot, _ *hostruntime.HeldPersistentNetwork) {
			s.Interfaces["veth9"] = 11
			s.Values["veth9/forwarding"] = 1
		}, "", "first at interface veth9 (ifindex 11), which is not in the record"},
		{"a second pool link", func(s *ForwardingSnapshot, _ *hostruntime.HeldPersistentNetwork) {
			s.Interfaces["acpo0000000000"] = 12
			s.Values["acpo0000000000/forwarding"] = 1
			s.Values["acpo0000000000/rp_filter"] = 2
		}, "", "first at interface acpo0000000000"},
		{"another interface's setting", func(s *ForwardingSnapshot, _ *hostruntime.HeldPersistentNetwork) { s.Values["eth0/forwarding"] = 0 }, "", "first at IPv4 setting eth0/forwarding=0 (record 1)"},
		{"a global setting", func(s *ForwardingSnapshot, _ *hostruntime.HeldPersistentNetwork) {
			s.Values["all/accept_redirects"] = 0
		}, "", "first at IPv4 setting all/accept_redirects=0 (record 1)"},
		{"the held link's setting not the default", func(s *ForwardingSnapshot, _ *hostruntime.HeldPersistentNetwork) {
			s.Values["acpo833f570589/forwarding"] = 0
		}, "", "acpo833f570589/forwarding=0 is not the default/forwarding copy"},
		{"the held link has an extra setting", func(s *ForwardingSnapshot, _ *hostruntime.HeldPersistentNetwork) {
			s.Values["acpo833f570589/proxy_arp"] = 0
		}, "", "acpo833f570589/proxy_arp=0 is not the default/proxy_arp copy"},
		{"the held link lacks a setting", func(s *ForwardingSnapshot, _ *hostruntime.HeldPersistentNetwork) {
			delete(s.Values, "acpo833f570589/rp_filter")
		}, "", "has 1 IPv4 settings, not the 2 default/ ones"},
		{"the held link recreated", func(s *ForwardingSnapshot, _ *hostruntime.HeldPersistentNetwork) { s.Interfaces["acpo833f570589"] = 10 }, "", "has ifindex 10, not the held allocation's recorded 9"},
		{"the held link's alias", nil, "agents-cloud:" + strings.Repeat("e", 32), "has the alias"},
		{"the held link absent", func(s *ForwardingSnapshot, _ *hostruntime.HeldPersistentNetwork) {
			delete(s.Interfaces, "acpo833f570589")
			for k := range s.Values {
				if strings.HasPrefix(k, "acpo833f570589/") {
					delete(s.Values, k)
				}
			}
		}, "", "is not on the host"},
		{"a wrong owner (its own link absent)", func(_ *ForwardingSnapshot, h *hostruntime.HeldPersistentNetwork) {
			h.ID, h.HostLink = strings.Repeat("e", 32), "acpoeeeeeeeeee"
		}, "agents-cloud:" + strings.Repeat("e", 32), "acpoeeeeeeeeee (ifindex 9) is not on the host"},
		{"a link not the claim's", func(_ *ForwardingSnapshot, h *hostruntime.HeldPersistentNetwork) { h.ID = strings.Repeat("e", 32) }, "", "is not claim"},
		{"no ifindex", func(_ *ForwardingSnapshot, h *hostruntime.HeldPersistentNetwork) { h.HostIfIndex = 0 }, "", "no held host link"},
	} {
		s, hh := cloneSnapshot(live), h
		if c.edit != nil {
			c.edit(&s, &hh)
		}
		alias := aliasOf(heldTestID)
		if c.alias != "" {
			a := c.alias
			alias = func(string) (string, error) { return a, nil }
		}
		if e := verifyForwardingJournalExceptHeld(dir, sha, s, hh, alias); !errors.Is(e, ErrRecoveryRequired) || !strings.Contains(e.Error(), c.want) {
			t.Errorf("%s: %v (want %q)", c.name, e, c.want)
		}
	}
	// After the helper stop (no live link): the unmodified check holds, and
	// the held variant has nothing to exempt.
	record := forwardingTarget(before)
	if e := verifyForwardingJournal(dir, sha, record); e != nil {
		t.Fatal(e)
	}
	if e := verifyForwardingJournalExceptHeld(dir, sha, record, h, aliasOf(heldTestID)); e == nil {
		t.Fatal("the held variant passed with no held link")
	}
	if e := verifyForwardingJournalExceptHeld(dir, sha, live, h, func(string) (string, error) { return "", os.ErrNotExist }); e == nil || !strings.Contains(e.Error(), "alias is unreadable") {
		t.Fatalf("an unreadable alias: %v", e)
	}
}

// TestForwardingExceptHeldValidatesTheClaim: an invalid held claim refuses
// before anything is read.
func TestForwardingExceptHeldValidatesTheClaim(t *testing.T) {
	for _, held := range []string{"", "x", strings.Repeat("A", 32), strings.Repeat("a", 31), "../" + strings.Repeat("a", 29)} {
		if _, e := VerifyIPv4ForwardingPreparedExceptHeld(context.Background(), "/nonexistent", held); e == nil || !strings.Contains(e.Error(), "32 lowercase hex") {
			t.Errorf("held %q: %v", held, e)
		}
	}
}
