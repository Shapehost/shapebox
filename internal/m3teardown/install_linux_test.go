//go:build linux

package m3teardown

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

// TestRevokedNodeUnitDownPlansAndApplies is the lab02 state after F/C on
// 19 November: the node is Revoked in the control plane and its unit has no
// process, failed after StartLimitBurst (or caught between two attempts, or
// stopped). Plan accepts it with --revocation revoked only; apply stops it
// (ending any pending restart), resets a failed unit and tears down as usual.
func TestRevokedNodeUnitDownPlansAndApplies(t *testing.T) {
	for _, form := range [][2]string{{"failed", "failed"}, {"inactive", "dead"}, {"activating", "auto-restart"}} {
		t.Run(form[0]+"/"+form[1], func(t *testing.T) {
			f := newFixture(t)
			f.revokedNodeDown(form[0], form[1])
			sha, m, err := f.plan(RevocationRevoked, DatabaseKeep)
			if err != nil {
				t.Fatalf("plan refused the revoked node unit: %v", err)
			}
			if u := m.Units[NodeUnit]; u.ActiveState != form[0] || u.SubState != form[1] || u.MainPID != 0 {
				t.Fatalf("manifest node unit %+v", u)
			}
			if m.ControlPlane.Nodes[0].State != "Revoked" || !m.ControlPlane.Nodes[0].Revoked {
				t.Fatal("revocation not bound from the observation")
			}
			if len(f.host.stops)+len(f.host.resets) != 0 {
				t.Fatal("plan stopped or reset a unit")
			}
			r, err := f.apply(sha)
			if err != nil {
				t.Fatal(err)
			}
			f.assertTornDown(r, DatabaseKeep)
			// An inactive unit needs no stop; a failed one is reset after it.
			if (f.host.stops[NodeUnit] == 1) != (form[0] != "inactive") || (form[0] == "failed") != (f.host.resets[NodeUnit] == 1) {
				t.Fatalf("node stop %d reset %d", f.host.stops[NodeUnit], f.host.resets[NodeUnit])
			}
			if !r.NodeRevoked || r.Revocation != RevocationRevoked {
				t.Fatal("receipt does not record the revoked path")
			}
		})
	}
}

// TestRevokedNodeUnitLookAlikes: everything near the accepted forms refuses
// at plan, before any manifest exists.
func TestRevokedNodeUnitLookAlikes(t *testing.T) {
	failed := func(f *fixture) { f.revokedNodeDown("failed", "failed") }
	cases := map[string]func(f *fixture){
		"failed with a main process": func(f *fixture) {
			u := f.host.units[NodeUnit]
			u.ActiveState, u.SubState = "failed", "failed"
			f.host.units[NodeUnit] = u
		},
		"failed but the agent process remains": func(f *fixture) {
			p := f.host.procs[nodePID]
			failed(f)
			f.host.extra = []Process{p}
		},
		"failed with an orphan in the node cgroup": func(f *fixture) {
			failed(f)
			f.host.extra = []Process{{PID: 5100, PPID: 1, UIDs: []uint32{0, 0, 0, 0}, GIDs: []uint32{0, 0, 0, 0}, Exe: "/usr/bin/sleep", Cgroup: "/system.slice/" + NodeUnit}}
		},
		"failed but enabled": func(f *fixture) {
			failed(f)
			u := f.host.units[NodeUnit]
			u.UnitFileState = "enabled"
			f.host.units[NodeUnit] = u
		},
		"failed with a drop-in": func(f *fixture) {
			failed(f)
			u := f.host.units[NodeUnit]
			u.DropInPaths = "/run/systemd/system/" + NodeUnit + ".d/override.conf"
			f.host.units[NodeUnit] = u
		},
		"failed from another fragment": func(f *fixture) {
			failed(f)
			u := f.host.units[NodeUnit]
			u.FragmentPath = "/usr/lib/systemd/system/" + NodeUnit
			f.host.units[NodeUnit] = u
		},
		"failed and coupled": func(f *fixture) {
			failed(f)
			u := f.host.units[NodeUnit]
			u.Coupled = []string{"OnFailure:notify.service"}
			f.host.units[NodeUnit] = u
		},
		"failed unit file changed": func(f *fixture) {
			failed(f)
			f.file(UnitDir+"/"+NodeUnit, "[Unit]\nnode\n[Service]\nRestartPreventExitStatus=3\n", 0o644)
		},
		"failed but the node is not revoked": func(f *fixture) {
			failed(f)
			f.host.cp.Nodes[0].State, f.host.cp.Nodes[0].Revoked = "Validating", false
		},
		"failed but revoked_at only": func(f *fixture) {
			failed(f)
			f.host.cp.Nodes[0].State = "Ready"
		},
		"failed but another node": func(f *fixture) {
			failed(f)
			f.host.cp.Nodes[0].ID = strings.Repeat("0", 32)
		},
		"starting":      func(f *fixture) { f.revokedNodeDown("activating", "start") },
		"stopping":      func(f *fixture) { f.revokedNodeDown("deactivating", "stop-sigterm") },
		"failed dead":   func(f *fixture) { f.revokedNodeDown("failed", "dead") },
		"helper failed": func(f *fixture) { failed(f); f.revokedHelperDown("failed", "failed") },
		"helper restarting": func(f *fixture) {
			failed(f)
			f.revokedHelperDown("activating", "auto-restart")
		},
		"failed with credentials left": func(f *fixture) {
			failed(f)
			f.dir(NodeCredentials, 0o700)
		},
		"helper stopped with its runtime directory left": func(f *fixture) {
			f.revokedHelperDown("inactive", "dead")
			f.dir(HelperRuntimeDir, 0o750)
		},
		"cp failed": func(f *fixture) {
			failed(f)
			u := f.host.units[CPUnit]
			delete(f.host.procs, u.MainPID)
			u.ActiveState, u.SubState, u.MainPID = "failed", "failed", 0
			f.host.units[CPUnit] = u
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			mutate(f)
			if _, _, err := f.plan(RevocationRevoked, DatabaseKeep); err == nil {
				t.Fatal("plan accepted")
			} else {
				t.Log(err)
			}
			if ok, _ := exists(f.env.path(StateDir + "/" + manifestName)); ok {
				t.Fatal("refused plan wrote a manifest")
			}
			if len(f.host.stops)+len(f.host.resets) != 0 {
				t.Fatal("refused plan touched a unit")
			}
		})
	}
	// A down node needs the revoked path: not-reached (with a decision for a
	// node the snapshot shows Validating) refuses it.
	t.Run("down without revocation", func(t *testing.T) {
		f := newFixture(t)
		failed(f)
		f.host.cp.Nodes[0].State, f.host.cp.Nodes[0].Revoked = "Validating", false
		f.decision(ReservedNodeID)
		if _, _, err := f.plan(RevocationNotReached, DatabaseKeep); err == nil {
			t.Fatal("not-reached accepted a down node unit")
		}
	})
}

// TestRevokedNodeUnitChangesAfterPlan: between plan and apply the node unit
// may only stay down or leave its restart cycle into another accepted form;
// a node agent that comes back must be the exact identity.
func TestRevokedNodeUnitChangesAfterPlan(t *testing.T) {
	t.Run("auto-restart then failed", func(t *testing.T) {
		f := newFixture(t)
		f.revokedNodeDown("activating", "auto-restart")
		sha := f.mustPlan(RevocationRevoked, DatabaseKeep)
		f.revokedNodeDown("failed", "failed")
		r, err := f.apply(sha)
		if err != nil {
			t.Fatal(err)
		}
		f.assertTornDown(r, DatabaseKeep)
	})
	t.Run("foreign agent appears", func(t *testing.T) {
		f := newFixture(t)
		f.revokedNodeDown("failed", "failed")
		sha := f.mustPlan(RevocationRevoked, DatabaseKeep)
		u := f.host.units[NodeUnit]
		u.ActiveState, u.SubState, u.MainPID = "active", "running", 5200
		f.host.units[NodeUnit] = u
		p := f.host.procs[cpPID]
		p.PID = 5200
		p.Cmdline = []string{nodeAgentExe(), "run"}
		p.Exe, p.Cgroup = nodeAgentExe(), "/system.slice/"+NodeUnit
		f.host.procs[5200] = p
		if _, err := f.apply(sha); err == nil {
			t.Fatal("apply accepted a foreign node agent")
		}
		f.nothingMoved()
		if len(f.host.stops) != 0 {
			t.Fatal("services stopped before the refusal")
		}
	})
}

// TestControlPlaneAccountFromReceipt: the control-plane account's IDs are the
// receipt's, never a fixed 987, and must agree with every other observation.
func TestControlPlaneAccountFromReceipt(t *testing.T) {
	t.Run("other allocated id", func(t *testing.T) {
		f := newFixtureCP(t, 986)
		sha, m, err := f.plan(RevocationRevoked, DatabaseDrop)
		if err != nil {
			t.Fatal(err)
		}
		if m.CPAccount != cpAccount(986, 986) || m.Services[CPUnit].UID != 986 || m.Accounts[1].User.UID != 986 {
			t.Fatalf("manifest control-plane account %+v %+v", m.CPAccount, m.Services[CPUnit])
		}
		r, err := f.apply(sha)
		if err != nil {
			t.Fatal(err)
		}
		f.assertTornDown(r, DatabaseDrop)
		if r.CPAccount.UID != 986 {
			t.Fatal("receipt control-plane account differs")
		}
	})
	receipt := func(uid, gid any) func(f *fixture) {
		return func(f *fixture) {
			f.receipts["cp-prepare"]["account"] = map[string]any{"name": CPUser, "uid": uid, "gid": gid}
			f.writeReceipt("cp-prepare")
		}
	}
	cases := map[string]func(f *fixture){
		"receipt names the object store id": receipt(ObjectStoreU, ObjectStoreU),
		"receipt names root":                receipt(0, 0),
		"receipt names the forwarding id":   receipt(ForwardUID, ForwardGID),
		"receipt names a user id":           receipt(1000, 1000),
		"receipt and account differ":        receipt(986, 986),
		"receipt gid differs":               receipt(labCPID, 986),
		"receipt id is negative":            receipt(-1, -1),
		"receipt name differs": func(f *fixture) {
			f.receipts["cp-prepare"]["account"] = map[string]any{"name": "agents-cloud-cp2", "uid": labCPID, "gid": labCPID}
			f.writeReceipt("cp-prepare")
		},
		"account has another uid": func(f *fixture) {
			a := f.host.accounts[CPUser]
			a.User.UID = 986
			f.host.accounts[CPUser] = a
		},
		"process runs as another uid": func(f *fixture) {
			p := f.host.procs[cpPID]
			p.UIDs = []uint32{986, 986, 986, 986}
			f.host.procs[cpPID] = p
		},
		"private file owned by another uid": func(f *fixture) { f.chown(CPPriv+"/server-key.pem", 986, labCPID) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			mutate(f)
			if _, _, err := f.plan(RevocationRevoked, DatabaseKeep); err == nil {
				t.Fatal("plan accepted")
			} else {
				t.Log(err)
			}
		})
	}
	// A process of the receipt's control-plane ID outside the unit is owned.
	t.Run("stray process of the control-plane uid", func(t *testing.T) {
		f := newFixtureCP(t, 986)
		f.host.extra = []Process{{PID: 5300, PPID: 1, UIDs: []uint32{986, 986, 986, 986}, GIDs: []uint32{986, 986, 986, 986}, Exe: "/usr/bin/sleep", Cgroup: "/system.slice/other.service"}}
		if _, _, err := f.plan(RevocationRevoked, DatabaseKeep); err == nil || !strings.Contains(err.Error(), "installation or runtime uid") {
			t.Fatalf("stray control-plane process not refused: %v", err)
		}
	})
}

// TestInstallationSpecificBindings: the route-account handling, relay share,
// uploaded key and inputs are the selected installation's exactly.
func TestInstallationSpecificBindings(t *testing.T) {
	setRelay := func(v any) func(f *fixture) {
		return func(f *fixture) {
			if v == nil {
				delete(f.receipts["node-prepare"], "relay_project_percent")
			} else {
				f.receipts["node-prepare"]["relay_project_percent"] = v
			}
			f.writeReceipt("node-prepare")
		}
	}
	nodeJSON := func(text string) func(f *fixture) {
		return func(f *fixture) {
			inputs := f.receipts["node-prepare"]["inputs"].(map[string]string)
			inputs["node.json"] = f.file(InputEtc+"/node.json", text, 0o600)
			f.writeReceipt("node-prepare")
		}
	}
	cases := map[string]func(f *fixture){
		"route receipt from the other ssh state": func(f *fixture) {
			r := f.receipts["route-account"]
			r["run_sshd_created"], r["reloaded"] = !f.in.SSHActive, !f.in.SSHActive
			f.writeReceipt("route-account")
		},
		"route receipt run_sshd_created flipped": func(f *fixture) {
			f.receipts["route-account"]["run_sshd_created"] = !f.in.runSSHDCreated()
			f.writeReceipt("route-account")
		},
		"route receipt ssh state word": func(f *fixture) {
			f.receipts["route-account"]["ssh_service_was"] = "activating"
			f.writeReceipt("route-account")
		},
		"journal from the other ssh state": func(f *fixture) { f.writeJournal(otherRoute()) },
		"relay share in the receipt":       setRelay(f50(selected.RelayProjectPercent)),
		"relay share as text":              setRelay("50"),
		"relay share in node.json":         nodeJSON(`{"input":"node.json","relay_project_percent":40}`),
		"relay share as a float":           nodeJSON(`{"input":"node.json","relay_project_percent":50.0}`),
		"key mode":                         func(f *fixture) { os.Chmod(f.env.path(ToolDir+"/m3-forward.pub"), os.FileMode(f.in.ToolKeyMode^0o266)) },
		"tool tests uploaded with other bytes": func(f *fixture) {
			f.file(ToolDir+"/test_m3_lab02_install.py", "other tool tests", 0o400)
		},
		"candidate missing": func(f *fixture) { os.RemoveAll(f.env.path(f.in.Inputs[1])) },
		"release missing":   func(f *fixture) { os.RemoveAll(f.env.path(f.in.Inputs[0])) },
		"candidate is a link": func(f *fixture) {
			os.RemoveAll(f.env.path(f.in.Inputs[1]))
			os.Symlink("/tmp", f.env.path(f.in.Inputs[1]))
		},
		"journal on another day": func(f *fixture) {
			day := f.in.Day
			f.in.Day = "2026-11-17"
			f.writeJournal(ExpectedJournal())
			f.in.Day = day
		},
	}
	if selected.RelayProjectPercent != 0 {
		cases["relay share missing from the receipt"] = setRelay(nil)
		cases["relay share missing from node.json"] = nodeJSON(`{"input":"node.json"}`)
		cases["relay share differs in the receipt"] = setRelay(40)
	}
	if selected.ToolKeySHA256 != "" {
		cases["key bytes differ but authorized_keys follows"] = func(f *fixture) {
			// A different valid key with a matching restricted line still
			// differs from the sealed key's recorded hash.
			pub := "ssh-ed25519 " + f.pubB64 + " other-comment\n"
			os.Chmod(f.env.path(ToolDir+"/m3-forward.pub"), 0o600)
			f.file(ToolDir+"/m3-forward.pub", pub, os.FileMode(f.in.ToolKeyMode))
		}
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			mutate(f)
			if _, _, err := f.plan(RevocationRevoked, DatabaseKeep); err == nil {
				t.Fatal("plan accepted")
			} else {
				t.Log(err)
			}
		})
	}
	t.Run("tool tests uploaded with the pinned bytes", func(t *testing.T) {
		f := newFixture(t)
		f.file(ToolDir+"/test_m3_lab02_install.py", "tool tests", 0o400)
		f.mustPlan(RevocationRevoked, DatabaseKeep)
	})
}

// f50 is a relay share the selected installation did not record: 50 where it
// recorded none, otherwise 51.
func f50(recorded int) int {
	if recorded == 0 {
		return 50
	}
	return recorded + 1
}

// TestInputsAndInstallationBoundAtApply: the inputs stay unchanged through
// apply, and a manifest edited to another installation's bindings refuses.
func TestInputsAndInstallationBoundAtApply(t *testing.T) {
	rewrite := func(f *fixture, edit func(m *Manifest)) string {
		var m Manifest
		if err := f.env.readPrivate(StateDir+"/"+manifestName, &m); err != nil {
			f.t.Fatal(err)
		}
		edit(&m)
		os.Remove(f.env.path(StateDir + "/" + manifestName))
		if err := f.env.writeNew(StateDir+"/"+manifestName, &m); err != nil {
			f.t.Fatal(err)
		}
		r, _ := f.env.fileRecord(StateDir+"/"+manifestName, f.env.rootOnly())
		return r.SHA256
	}
	cases := map[string]func(f *fixture, sha string) string{
		"candidate gained a file": func(f *fixture, sha string) string {
			f.file(f.in.Inputs[1]+"/data.ext4", "data", 0o644)
			return sha
		},
		"release entry changed": func(f *fixture, sha string) string {
			os.Chmod(f.env.path(f.in.Inputs[0]+"/extracted"), 0o700)
			return sha
		},
		"manifest names another installation": func(f *fixture, sha string) string {
			return rewrite(f, func(m *Manifest) {
				for _, other := range installations {
					if other.Name != selected.Name {
						m.Installation = other.Name
					}
				}
			})
		},
		"manifest control-plane account is the object store's": func(f *fixture, sha string) string {
			return rewrite(f, func(m *Manifest) {
				m.CPAccount = cpAccount(ObjectStoreU, ObjectStoreU)
				m.Services = serviceIdentities(m.CPAccount, m.HelperDelegated)
				m.Accounts[1] = expectedAccount(m.CPAccount)
			})
		},
		"manifest control-plane account moved consistently": func(f *fixture, sha string) string {
			return rewrite(f, func(m *Manifest) {
				m.CPAccount = cpAccount(986, 986)
				m.Services = serviceIdentities(m.CPAccount, m.HelperDelegated)
				m.Accounts[1] = expectedAccount(m.CPAccount)
			})
		},
		"manifest relay share": func(f *fixture, sha string) string {
			return rewrite(f, func(m *Manifest) { m.RelayProjectPercent = f50(selected.RelayProjectPercent) })
		},
		// A forged journal hash moved consistently into the manifest's own
		// inventory passes loadManifest; the live inventory refuses it.
		"manifest journal hash and its inventory forged together": func(f *fixture, sha string) string {
			return rewrite(f, func(m *Manifest) {
				fake := JournalPrefix + strings.Repeat("0", 64-len(JournalPrefix))
				m.Journal.SHA256 = fake
				for i := range m.Entries {
					if m.Entries[i].Source == InstallState {
						r := m.Entries[i].Inventory["journal.jsonl"]
						r.SHA256 = fake
						m.Entries[i].Inventory["journal.jsonl"] = r
					}
				}
			})
		},
		"install journal rewritten after plan": func(f *fixture, sha string) string {
			raw, _ := os.ReadFile(f.env.path(InstallJournal))
			os.Chmod(f.env.path(InstallJournal), 0o600)
			os.WriteFile(f.env.path(InstallJournal), append(raw[:len(raw)-1:len(raw)-1], ' ', '\n'), 0o600)
			return sha
		},
		"manifest drops the candidate listing": func(f *fixture, sha string) string {
			return rewrite(f, func(m *Manifest) { delete(m.Listings, f.in.Inputs[1]) })
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			sha := mutate(f, f.mustPlan(RevocationRevoked, DatabaseKeep))
			if _, err := f.apply(sha); err == nil {
				t.Fatal("apply accepted")
			} else {
				t.Log(err)
			}
			f.nothingMoved()
			if len(f.host.stops) != 0 || f.host.recovers != 0 {
				t.Fatalf("services stopped before the refusal: %v", f.host.stops)
			}
		})
	}
}

// TestPlanOutputBindsTheInstallation: the manifest is self-describing.
func TestPlanOutputBindsTheInstallation(t *testing.T) {
	f := newFixture(t)
	_, m, err := f.plan(RevocationRevoked, DatabaseKeep)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(f.env.path(StateDir + "/" + manifestName))
	var top map[string]json.RawMessage
	if json.Unmarshal(raw, &top) != nil {
		t.Fatal("manifest unreadable")
	}
	for k, want := range map[string]string{"installation": fmt.Sprintf("%q", ArchiveID), "relay_project_percent": fmt.Sprint(selected.RelayProjectPercent), "version": "2"} {
		if string(top[k]) != want {
			t.Fatalf("manifest %s = %s, want %s", k, top[k], want)
		}
	}
	for _, d := range selected.Inputs {
		if _, ok := m.Listings[d]; !ok {
			t.Fatalf("input %s not listed", d)
		}
	}
	if m.Journal.TicketSource != f.ticket || (selected.TicketSource != "" && m.Journal.TicketSource != selected.TicketSource) {
		t.Fatal("ticket source not bound")
	}
}

// TestLoadManifestRefusesForgedBindings: apply's manifest check itself
// refuses a manifest for another installation or with a control-plane account
// outside the accepted IDs, even when the rest of the manifest is consistent
// with it (the guards and live identities refuse such a manifest too).
func TestLoadManifestRefusesForgedBindings(t *testing.T) {
	cases := map[string]func(m *Manifest){
		"another installation": func(m *Manifest) {
			for _, other := range installations {
				if other.Name != selected.Name {
					m.Installation = other.Name
				}
			}
		},
		"control-plane account outside the system IDs": func(m *Manifest) {
			m.CPAccount = cpAccount(ObjectStoreU, ObjectStoreU)
			m.Services = serviceIdentities(m.CPAccount, m.HelperDelegated)
			m.Accounts[1] = expectedAccount(m.CPAccount)
		},
		"control-plane account renamed": func(m *Manifest) {
			m.CPAccount.Name = "agents-cloud-cp2"
			m.Services = serviceIdentities(m.CPAccount, m.HelperDelegated)
			m.Accounts[1] = expectedAccount(m.CPAccount)
		},
		"relay share": func(m *Manifest) { m.RelayProjectPercent = f50(selected.RelayProjectPercent) },
		// The journal hash plan printed (and the receipt reports) must be the
		// inventoried file's; for 19 November nothing else records it.
		"journal hash not the inventoried file's": func(m *Manifest) {
			m.Journal.SHA256 = JournalPrefix + strings.Repeat("0", 64-len(JournalPrefix))
		},
		"journal line count": func(m *Manifest) { m.Journal.Lines = 56 },
		"receipt hash not the inventoried file's": func(m *Manifest) {
			// A prefix pin leaves room for another hash; a full pin refuses
			// any other value itself.
			p := ReceiptPrefixes["cp-prepare"]
			if len(p) == 64 {
				p = p[:8]
			}
			m.ReceiptSHA256["cp-prepare"] = p + strings.Repeat("0", 64-len(p))
		},
		"receipt missing": func(m *Manifest) { delete(m.ReceiptSHA256, "node-prepare") },
		"extra receipt":   func(m *Manifest) { m.ReceiptSHA256["preflight"] = strings.Repeat("a", 64) },
		"receipt not the installation's pin": func(m *Manifest) {
			for i := range m.Entries {
				if m.Entries[i].Source == InstallState {
					r := m.Entries[i].Inventory["cp-start.json"]
					r.SHA256 = strings.Repeat("e", 64)
					m.Entries[i].Inventory["cp-start.json"] = r
				}
			}
			m.ReceiptSHA256["cp-start"] = strings.Repeat("e", 64)
		},
		"ticket source": func(m *Manifest) {
			if selected.TicketSource == "" {
				m.Journal.Lines = 0
				return
			}
			m.Journal.TicketSource = "/root/ticket"
		},
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.mustPlan(RevocationRevoked, DatabaseKeep)
			var m Manifest
			if err := f.env.readPrivate(StateDir+"/"+manifestName, &m); err != nil {
				t.Fatal(err)
			}
			edit(&m)
			os.Remove(f.env.path(StateDir + "/" + manifestName))
			if err := f.env.writeNew(StateDir+"/"+manifestName, &m); err != nil {
				t.Fatal(err)
			}
			r, _ := f.env.fileRecord(StateDir+"/"+manifestName, f.env.rootOnly())
			if _, err := f.env.loadManifest(r.SHA256); err == nil {
				t.Fatal("forged manifest loaded")
			} else {
				t.Log(err)
			}
		})
	}
}

// TestReviewR3Bindings closes the gaps the r3 review's mutations found: each
// subtest fails with one of the review's surviving mutations applied.
func TestReviewR3Bindings(t *testing.T) {
	// Every other check agrees with the receipt here (NSS, the running CP,
	// the owners under /etc/agents-cloud), so only validCPAccount on the
	// receipt refuses, and it must refuse at plan, before any manifest.
	for _, id := range []uint32{1000, 50} {
		t.Run(fmt.Sprintf("consistent control-plane account %d outside the system IDs", id), func(t *testing.T) {
			f := newFixtureCP(t, id)
			_, _, err := f.plan(RevocationRevoked, DatabaseKeep)
			if err == nil || !strings.Contains(err.Error(), "cp-prepare receipt account differs") {
				t.Fatalf("plan: %v", err)
			}
			if ok, _ := exists(f.env.path(StateDir + "/" + manifestName)); ok {
				t.Fatal("refused plan wrote a manifest")
			}
		})
	}
	// A unit this run has not begun to stop may be down only in its accepted
	// form (installUnitAccepted); a stop intent is what lets resume accept
	// any other down unit. The CP and helper crashing after plan refuses
	// before the first stop.
	down := map[string]func(f *fixture){
		"control plane failed after plan": func(f *fixture) {
			u := f.host.units[CPUnit]
			delete(f.host.procs, u.MainPID)
			u.ActiveState, u.SubState, u.MainPID = "failed", "failed", 0
			f.host.units[CPUnit] = u
		},
		"control plane stopped after plan": func(f *fixture) {
			u := f.host.units[CPUnit]
			delete(f.host.procs, u.MainPID)
			u.ActiveState, u.SubState, u.MainPID = "inactive", "dead", 0
			f.host.units[CPUnit] = u
		},
		"helper failed after plan": func(f *fixture) {
			u := f.host.units[HelperUnit]
			delete(f.host.procs, u.MainPID)
			u.ActiveState, u.SubState, u.MainPID = "failed", "failed", 0
			f.host.units[HelperUnit] = u
		},
	}
	for name, mutate := range down {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.revokedNodeDown("failed", "failed")
			sha := f.mustPlan(RevocationRevoked, DatabaseKeep)
			mutate(f)
			if _, err := f.apply(sha); err == nil || !strings.Contains(err.Error(), "unaccepted state") {
				t.Fatalf("apply: %v", err)
			}
			f.nothingMoved()
			if len(f.host.stops)+len(f.host.resets) != 0 || f.host.recovers != 0 {
				t.Fatalf("units touched before the refusal: %v %v", f.host.stops, f.host.resets)
			}
		})
	}
	t.Run("stray process with only the control-plane gid", func(t *testing.T) {
		f := newFixtureCP(t, 986)
		f.host.extra = []Process{{PID: 5301, PPID: 1, UIDs: []uint32{1500, 1500, 1500, 1500}, GIDs: []uint32{986, 986, 986, 986}, Exe: "/usr/bin/sleep", Cgroup: "/system.slice/other.service"}}
		if _, _, err := f.plan(RevocationRevoked, DatabaseKeep); err == nil || !strings.Contains(err.Error(), "installation or runtime gid") {
			t.Fatalf("stray control-plane-gid process not refused: %v", err)
		}
	})
	// Files outside the allowlist that the control-plane account owns (by
	// UID or GID alone) would be orphaned by its removal: plan reports them.
	t.Run("preserved entries owned by the control-plane account are reported", func(t *testing.T) {
		f := newFixtureCP(t, 986)
		f.dir("/opt/stray-cp-uid", 0o755)
		f.chown("/opt/stray-cp-uid", 986, 0)
		f.dir("/opt/stray-cp-gid", 0o755)
		f.chown("/opt/stray-cp-gid", 0, 986)
		_, m, err := f.plan(RevocationRevoked, DatabaseKeep)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"/opt/stray-cp-gid", "/opt/stray-cp-uid"}
		got := []string{}
		for _, p := range m.OrphanedOwnership {
			if strings.HasPrefix(p, "/opt/stray-cp-") {
				got = append(got, p)
			}
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("orphaned ownership %v", m.OrphanedOwnership)
		}
	})
}
