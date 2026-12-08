//go:build linux

package m3purge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/ccycv/agents-cloud/internal/m3teardown"
)

// The fixture is the 19 November archive shape written out by hand: the four
// m3-20261119 anchors holding the 21 archived trees as the teardown leaves
// them (tool trees per internal/m3teardown/shape.go, product trees per the
// product installer, the node's settled state), and the teardown state
// directory with the records the teardown writes. It also holds the four
// m3-20261118 anchors (H3 = retain) with secrets of their own.

const (
	cpID     = 987
	nodeID   = 61002
	smokeID  = 61001
	hexA     = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	recovery = "certificate-recovery-" + hexA + ".json"
)

var errCrash = errors.New("simulated crash")

type node struct {
	rel     string
	kind    string // dir, file, link
	uid     int
	gid     int
	mode    os.FileMode
	content string
}

func d(rel string, uid, gid int, mode os.FileMode) node { return node{rel, "dir", uid, gid, mode, ""} }
func fl(rel string, uid, gid int, mode os.FileMode, c string) node {
	return node{rel, "file", uid, gid, mode, c}
}

// shape is the 19 November tree of each allowlisted source.
func shape() map[string][]node {
	agent := "releases/" + strings.Repeat("5", 64)
	return map[string][]node{
		m3teardown.SSHDFragment:                           {fl(".", 0, 0, 0o644, m3teardown.FragmentText)},
		m3teardown.ForwardHome:                            {d(".", 0, 0, 0o755), d(".ssh", 0, 0, 0o755), fl(".ssh/authorized_keys", 0, 0, 0o644, "restrict ssh-ed25519 AAAA m3-forward\n")},
		m3teardown.WantsDir + "/" + m3teardown.CPUnit:     {{".", "link", 0, 0, 0o777, m3teardown.UnitDir + "/" + m3teardown.CPUnit}},
		m3teardown.UnitDir + "/" + m3teardown.CPUnit:      {fl(".", 0, 0, 0o644, "[Unit]\ncontrol plane\n")},
		m3teardown.UnitDir + "/" + m3teardown.NodeUnit:    {fl(".", 0, 0, 0o644, "[Unit]\nnode\n")},
		m3teardown.UnitDir + "/" + m3teardown.HelperUnit:  {fl(".", 0, 0, 0o644, "[Unit]\nhelper\n")},
		m3teardown.UnitDir + "/" + m3teardown.NetworkUnit: {fl(".", 0, 0, 0o644, "[Unit]\nnetwork\n")},
		m3teardown.ConfigRoot: {d(".", 0, 0, 0o700), fl("network.json", 0, 0, 0o600, `{"version":1}`), fl("node.json", 0, 0, 0o600, `{"node":true}`),
			fl("helper.json", 0, 0, 0o600, `{"helper":true}`), fl("ticket", 0, 0, 0o600, "ticket secret 1"), fl("smoke-profile.json", 0, 0, 0o600, "{}"),
			fl("server-ca.pem", 0, 0, 0o600, "server ca"), fl("node-ca.pem", 0, 0, 0o600, "node ca"), fl("preflight.json", 0, 0, 0o600, "{}"),
			fl("runtime-trust.json", 0, 0, 0o600, `{"public_key":"x"}`)},
		m3teardown.InputEtc: {d(".", 0, 0, 0o700), fl("server-ca.pem", 0, 0, 0o644, "server ca"), fl("node-ca.pem", 0, 0, 0o644, "node ca"),
			fl("ticket", 0, 0, 0o600, "ticket secret 2"), fl("node.json", 0, 0, 0o600, `{"relay_project_percent":50}`), fl("preflight.json", 0, 0, 0o600, "{}"),
			fl("runtime-trust.json", 0, 0, 0o600, "{}"), fl("smoke-profile.json", 0, 0, 0o600, "{}"), fl("services.json", 0, 0, 0o600, "{}"),
			fl("service-plan.json", 0, 0, 0o644, "{}")},
		m3teardown.CPEtc: {d(".", 0, cpID, 0o750), fl("control-plane.json", 0, cpID, 0o640, `{"listen":"127.0.0.1:18443"}`),
			fl("server-ca.pem", 0, 0, 0o644, "server ca"), fl("node-ca.pem", 0, 0, 0o644, "node ca"), d("private", cpID, cpID, 0o700),
			fl("private/database-url", cpID, cpID, 0o600, "postgres://role:pw@127.0.0.1/db"), fl("private/server.pem", cpID, cpID, 0o600, "leaf"),
			fl("private/server-key.pem", cpID, cpID, 0o600, "leaf key"), d("private/node-ca", cpID, cpID, 0o700),
			fl("private/node-ca/ca.pem", cpID, cpID, 0o600, "node ca"), fl("private/node-ca/ca-key.pem", cpID, cpID, 0o600, "node ca key"),
			fl("private/execution.key", cpID, cpID, 0o600, "exec key"), fl("private/bootstrap.token", cpID, cpID, 0o600, "token")},
		m3teardown.ReleaseRoot: {d(".", 0, 0, 0o755), d("releases", 0, 0, 0o755), d(agent, 0, 0, 0o755), fl(agent+"/node-agent", 0, 0, 0o555, "node-agent-binary")},
		m3teardown.InputOpt:    {d(".", 0, 0, 0o755), fl("node-agent", 0, 0, 0o755, "node-agent-binary")},
		m3teardown.CPOpt:       {d(".", 0, 0, 0o755), d("bin", 0, 0, 0o755), fl("bin/control-plane", 0, 0, 0o755, "cp"), fl("bin/vmctl", 0, 0, 0o755, "vmctl")},
		m3teardown.Install20261119.ToolDir: {d(".", 0, 0, 0o700), fl("m3_lab02_install.py", 0, 0, 0o400, "tool"),
			fl("m3-forward.pub", 0, 0, 0o400, "ssh-ed25519 AAAA operator\n"), fl("test_m3_lab02_install.py", 0, 0, 0o400, "tests")},
		m3teardown.CADir: {d(".", 0, 0, 0o700), fl("ca-key.pem", 0, 0, 0o600, "ca key"), fl("ca.pem", 0, 0, 0o644, "server ca"),
			fl("server.csr", 0, 0, 0o644, "csr"), fl("server.pem", 0, 0, 0o644, "leaf"), fl("server.ext", 0, 0, 0o600, "ext")},
		m3teardown.MountTarget: {d(".", 0, 0, 0o700)},
		m3teardown.NodeState: {d(".", nodeID, nodeID, 0o700), fl("identity.json", nodeID, nodeID, 0o600, `{"key_pem":"node key"}`),
			fl("lock", nodeID, nodeID, 0o600, ""), fl("revoked.json", nodeID, nodeID, 0o600, `{"node_id":"fb235e48"}`),
			d("command-inbox", nodeID, nodeID, 0o700), fl("command-inbox/1.json", nodeID, nodeID, 0o600, "{}"),
			fl(recovery, nodeID, nodeID, 0o600, `{"key_pem":"old key"}`), d("qualification-history", nodeID, nodeID, 0o700),
			fl("qualification-history/q.json", nodeID, nodeID, 0o600, "{}")},
		m3teardown.ServiceJournal: {d(".", 0, 0, 0o700), fl("intent.json", 0, 0, 0o600, "{}"), fl("complete.json", 0, 0, 0o600, "{}")},
		m3teardown.NetworkJournal: {d(".", 0, 0, 0o700), d(m3teardown.BootID, 0, 0, 0o700), fl(m3teardown.BootID+"/intent.json", 0, 0, 0o600, "{}"),
			fl(m3teardown.BootID+"/complete.json", 0, 0, 0o600, `{"rolled_back":true}`)},
		m3teardown.RuntimeRoot: {d(".", 0, 0, 0o700), fl(m3teardown.FirecrackerName, 0, 0, 0o555, "fc"), fl(m3teardown.JailerName, 0, 0, 0o555, "jailer"),
			d("workspace", 0, nodeID, 0o750), d("workspace/qualification", smokeID, smokeID, 0o700),
			fl("workspace/qualification/receipt.json", smokeID, smokeID, 0o600, `{"cleanup_verified":true}`)},
		m3teardown.InstallState: {d(".", 0, 0, 0o700), fl("journal.jsonl", 0, 0, 0o600, "{}\n"), fl("route-account.json", 0, 0, 0o400, "{}"),
			fl("cp-prepare.json", 0, 0, 0o400, "{}"), fl("cp-start.json", 0, 0, 0o400, "{}"), fl("node-prepare.json", 0, 0, 0o400, "{}")},
	}
}

// expectedRemovals is the 19 November removal set, written out.
var expectedRemovals = []string{
	"/etc/.agents-cloud-recovery-m3-20261119/services-configuration/ticket",
	"/etc/.agents-cloud-recovery-m3-20261119/input-configuration/ticket",
	"/etc/.agents-cloud-recovery-m3-20261119/control-plane-configuration/private/bootstrap.token",
	"/etc/.agents-cloud-recovery-m3-20261119/control-plane-configuration/private/database-url",
	"/etc/.agents-cloud-recovery-m3-20261119/control-plane-configuration/private/execution.key",
	"/etc/.agents-cloud-recovery-m3-20261119/control-plane-configuration/private/node-ca/ca-key.pem",
	"/etc/.agents-cloud-recovery-m3-20261119/control-plane-configuration/private/server-key.pem",
	"/var/lib/.agents-cloud-recovery-m3-20261119/server-ca/ca-key.pem",
	"/var/lib/agents-cloud/.recovery-m3-20261119/service-agent/" + recovery,
	"/var/lib/agents-cloud/.recovery-m3-20261119/service-agent/identity.json",
}

type fixture struct {
	t        *testing.T
	env      *Env
	name     string
	manifest string
	held     []string
	// keepDir holds the keeper's hard links (see apply); kept maps a
	// removal index to its link.
	keepDir string
	kept    map[int]string
	keepN   int
}

func (f *fixture) p(logical string) string { return f.env.path(logical) }

func (f *fixture) mk(n node, at string) {
	f.t.Helper()
	p := f.p(at)
	var err error
	switch n.kind {
	case "dir":
		if err = os.MkdirAll(p, 0o700); err == nil {
			err = os.Chmod(p, n.mode)
		}
	case "file":
		if err = os.WriteFile(p, []byte(n.content), 0o600); err == nil {
			err = os.Chmod(p, n.mode)
		}
	case "link":
		err = os.Symlink(n.content, p)
	}
	if err == nil {
		err = os.Lchown(p, n.uid, n.gid)
	}
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) writeRecord(logical string, v any) string {
	f.t.Helper()
	raw := append(canonical(v), '\n')
	if err := os.WriteFile(f.p(logical), raw, 0o600); err != nil {
		f.t.Fatal(err)
	}
	os.Chmod(f.p(logical), 0o600)
	return digest(raw)
}

func (f *fixture) inv(logical string) Inventory {
	f.t.Helper()
	inv, err := f.env.inventory(logical)
	if err != nil {
		f.t.Fatal(err)
	}
	return inv
}

func setBound(t *testing.T, b Binding) {
	prev := Bound
	Bound = b
	t.Cleanup(func() { Bound = prev })
}

func testEnv(root string) *Env {
	return &Env{Root: root,
		Identity: func() (Identity, error) {
			return Identity{m3teardown.Hostname, m3teardown.VMUUID, m3teardown.BootID}, nil
		},
		FSType:  func(string) (int64, error) { return FSExt4, nil },
		Mounts:  func() ([]string, error) { return nil, nil },
		Holders: openHolders,
	}
}

// writeArchive builds one installation's archive (its anchors and, when
// state is set, the teardown state in the 19 November state directory).
func (f *fixture) writeArchive(name string, state bool, extra func(map[string][]node)) Binding {
	t := f.t
	anchors := AnchorsOf(name)
	in := *m3teardown.Install20261119
	in.Name = name
	m3teardown.Use(&in)
	defer bind()
	spec := m3teardown.Allowlist()
	sh := shape()
	if extra != nil {
		extra(sh)
	}
	ownerJSON := map[string]string{"archive_id": name, "manifest_sha256": strings.Repeat("0", 64)}
	for _, a := range anchors {
		f.mk(d(".", 0, 0, 0o700), a)
	}
	b := Binding{Anchors: anchors, InventoryPrefixes: map[string]string{}, JournalSHA256: strings.Repeat("1", 64), DumpSHA256: digest([]byte("PGDMP"))}
	m := m3teardown.Manifest{Version: 2, Scope: teardownScope, Installation: name, Hostname: m3teardown.Hostname, VMUUID: m3teardown.VMUUID, BootID: m3teardown.BootID,
		Revocation: "revoked", Database: "drop", Journal: m3teardown.JournalBinding{SHA256: b.JournalSHA256, Lines: 57},
		CPAccount: m3teardown.AccountSpec{Name: m3teardown.CPUser, UID: cpID, GID: cpID, Gecos: m3teardown.CPGecos, Home: m3teardown.NoHome, Shell: m3teardown.NoLogin}}
	settled := map[string]Inventory{}
	var fwd teardownForwarding
	rc := m3teardown.Receipt{Version: 2, Scope: teardownScope, Installation: name, VMUUID: m3teardown.VMUUID, BootID: m3teardown.BootID, InstallJournalSHA256: b.JournalSHA256,
		Revocation: "revoked", NodeRevoked: true, CPAccount: m.CPAccount, Database: "drop", DatabaseDump: m3teardown.DumpRecord{SHA256: b.DumpSHA256},
		Anchors: anchors, AccountsRemoved: []string{m3teardown.ForwardUser, m3teardown.CPUser, m3teardown.NodeUser},
		ServicesAbsent: true, InstallPathsAbsent: true, ListenerAbsent: true, ForwardingRemoved: true, LeftInPlace: map[string]string{}}
	for _, s := range spec {
		nodes := sh[s.Source]
		if nodes == nil {
			t.Fatalf("fixture has no shape for %s", s.Source)
		}
		for _, n := range nodes {
			at := s.Target
			if n.rel != "." {
				at += "/" + n.rel
			}
			f.mk(n, at)
		}
		for _, n := range nodes { // directory modes after their children exist
			if n.kind == "dir" {
				at := s.Target
				if n.rel != "." {
					at += "/" + n.rel
				}
				os.Chmod(f.p(at), n.mode)
			}
		}
		inv := f.inv(s.Target)
		en := m3teardown.ManifestEntry{EntrySpec: s, Present: true, Inventory: inv}
		switch string(s.Mutation) {
		case settledMutation:
			settled[s.Source] = inv
			// The plan-time inventory differs: the node was still writing.
			planned := Inventory{}
			for k, r := range inv {
				planned[k] = r
			}
			r := planned["."]
			r.Mode = 0o750
			planned["."] = r
			en.Inventory = planned
		case forwardingMutation:
			fwd.Journal = inv
			planned := Inventory{".": inv["."]}
			en.Inventory = planned
		}
		m.Entries = append(m.Entries, en)
		rc.Archived = append(rc.Archived, m3teardown.ArchivedEntry{Source: s.Source, Target: s.Target, Present: true, InventorySHA256: inventoryDigest(inv)})
		b.InventoryPrefixes[s.Target] = inventoryDigest(inv)[:8]
	}
	if !state {
		for _, a := range anchors {
			f.writeRecord(a+"/"+teardownAnchorOwner, ownerJSON)
		}
		return b
	}
	for _, p := range []string{m3teardown.LabRoot, filepath.Dir(TeardownState), TeardownState, TeardownState + "/steps"} {
		f.mk(d(".", 0, 0, 0o700), p)
	}
	f.mk(fl(".", 0, 0, 0o600, ""), TeardownState+"/"+teardownLock)
	f.mk(fl(".", 0, 0, 0o400, "PGDMP"), TeardownState+"/database.dump")
	b.ManifestSHA256 = f.writeRecord(TeardownState+"/"+teardownManifest, m)
	ownerJSON["manifest_sha256"] = b.ManifestSHA256
	for _, a := range anchors {
		f.writeRecord(a+"/"+teardownAnchorOwner, ownerJSON)
	}
	rc.ManifestSHA256 = b.ManifestSHA256
	f.writeRecord(TeardownState+"/"+teardownReceipt, rc)
	settledRaw, _ := json.Marshal(settled)
	f.writeRecord(TeardownState+"/"+teardownSettledStep, teardownStep{b.ManifestSHA256, teardownStepsSettled, settledRaw})
	fwdRaw, _ := json.Marshal(fwd)
	f.writeRecord(TeardownState+"/"+teardownForwardStep, teardownStep{b.ManifestSHA256, teardownStepsForward, fwdRaw})
	f.manifest = b.ManifestSHA256
	return b
}

// newFixture builds the 19 November archive with its teardown state, the
// 18 November anchors, and the operator's purge stage, and binds Bound to
// the fixture's teardown records.
func newFixture(t *testing.T, extra func(map[string][]node)) *fixture {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root required for ownership fixtures; run in the bounded Linux container")
	}
	root := t.TempDir()
	os.Chmod(root, 0o755)
	f := &fixture{t: t, env: testEnv(root), name: Installation}
	for _, p := range []string{"/etc", "/opt", "/var", "/var/lib", m3teardown.DataRoot} {
		f.mk(d(".", 0, 0, 0o755), p)
	}
	f.writeArchive(Retained, false, nil)
	b := f.writeArchive(Installation, true, extra)
	f.mk(d(".", 0, 0, 0o700), Stage)
	setBound(t, b)
	return f
}

func (f *fixture) plan() (string, *Plan, error) {
	return f.env.Plan(context.Background(), PlanOptions{ManifestSHA256: Bound.ManifestSHA256, Anchors: Bound.Anchors})
}

func (f *fixture) mustPlan() (string, *Plan) {
	f.t.Helper()
	sha, p, err := f.plan()
	if err != nil {
		f.t.Fatal(err)
	}
	return sha, p
}

// apply runs Apply with the fixture's inode keeper (TST-147). At each
// before-unlink fault point (after every check of the file, just before its
// unlink), once the test's own fault hook lets the unlink go ahead, the
// keeper hard-links the file the plan names into a directory outside the
// fixture tree, so the unlink frees the name but not the inode. A resume
// after a crash between an unlink and its done record checks the removal's
// recorded (dev, inode) for holders again. Were that inode freed, a file
// another process creates and holds open (a parallel test binary on a disk
// filesystem) could get the same number, and the resume would rightly refuse
// it as held open. A crash at before-unlink itself leaves the file with its
// one link.
func (f *fixture) apply(sha string) (*Receipt, error) {
	inner := f.env.Fault
	defer func() { f.env.Fault = inner }()
	f.env.Fault = func(point string) error {
		if inner != nil {
			if err := inner(point); err != nil {
				return err
			}
		}
		if i, ok := strings.CutPrefix(point, "before-unlink:"); ok {
			return f.keepInode(sha, i)
		}
		return nil
	}
	return f.env.Apply(context.Background(), sha)
}

// keepInode hard-links removal index's file into the fixture's keep
// directory (a second temporary directory on the same filesystem) and
// records the link in kept.
func (f *fixture) keepInode(sha, index string) error {
	n, err := strconv.Atoi(index)
	if err != nil {
		return err
	}
	p, err := f.env.loadPlan(sha)
	if err != nil {
		return err
	}
	for _, r := range p.Removals {
		if r.Index != n {
			continue
		}
		if f.keepDir == "" {
			f.keepDir = f.t.TempDir()
			f.kept = map[int]string{}
		}
		f.keepN++
		dst := filepath.Join(f.keepDir, fmt.Sprintf("%d-%d", n, f.keepN))
		if err = os.Link(f.p(r.Path), dst); err != nil {
			return fmt.Errorf("test fixture: keep the inode of %s: %w", r.Path, err)
		}
		f.kept[n] = dst
		return nil
	}
	return fmt.Errorf("test fixture: no removal %d in the plan", n)
}

// assertKept requires that the keeper holds removal r's recorded inode
// (still allocated, linked only from the keep directory), so no other file
// can have reused its number when a resume checks it for holders.
func (f *fixture) assertKept(r Removal) {
	f.t.Helper()
	var st unix.Stat_t
	if err := unix.Lstat(f.kept[r.Index], &st); err != nil {
		f.t.Fatalf("removal %d: no kept link: %v", r.Index, err)
	}
	if uint64(st.Dev) != r.Record.Device || st.Ino != r.Record.Inode || st.Nlink != 1 {
		f.t.Fatalf("removal %d: kept link %d:%d (%d links), want the recorded %d:%d", r.Index, st.Dev, st.Ino, st.Nlink, r.Record.Device, r.Record.Inode)
	}
}

// snapshot is every anchor's (both installations') full inventory and every
// teardown state file's record.
func (f *fixture) snapshot() map[string]Inventory {
	f.t.Helper()
	out := map[string]Inventory{}
	for _, a := range append(AnchorsOf(Installation), AnchorsOf(Retained)...) {
		if ok, _ := exists(f.p(a)); ok {
			out[a] = f.inv(a)
		}
	}
	out[TeardownState] = f.inv(TeardownState)
	return out
}

// assertOnlyRemoved requires the after-snapshot to equal before minus
// exactly the given paths.
func (f *fixture) assertOnlyRemoved(before, after map[string]Inventory, removed []string) {
	f.t.Helper()
	gone := map[string]bool{}
	for _, p := range removed {
		gone[p] = true
	}
	for root, inv := range before {
		for k, r := range inv {
			p := root
			if k != "." {
				p += "/" + k
			}
			g, ok := after[root][k]
			if gone[p] {
				if ok {
					f.t.Fatalf("expected removed: %s", p)
				}
				delete(gone, p)
				continue
			}
			if !ok || g != r {
				f.t.Fatalf("kept path changed or removed: %s", p)
			}
		}
		for k := range after[root] {
			if _, ok := inv[k]; !ok {
				f.t.Fatalf("new path appeared: %s/%s", root, k)
			}
		}
	}
	if len(gone) != 0 {
		f.t.Fatalf("removal paths not in the fixture: %v", gone)
	}
}

func removalPaths(rs []Removal) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.Path)
	}
	return out
}

func sortedStrings(s []string) []string {
	out := append([]string(nil), s...)
	sort.Strings(out)
	return out
}
