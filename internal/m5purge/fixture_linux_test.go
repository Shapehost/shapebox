//go:build linux

package m5purge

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

	"github.com/shapehost/shapebox/internal/m3teardown"
)

// The fixture is an r4 M5 archive written out by hand, in the shape
// internal/m3teardown's code defines (m5Allowlist, m5_apply.go stepLabArchive,
// m5_abandon.go): the four anchors holding the renamed trees, the data
// anchor holding owner.json and lab-fs (the lab filesystem copy, minus the
// images r4 verified in place and the special files it does not copy), and
// the teardown state with the records r4 writes (manifest, receipt, the
// settled and lab archive step records, the dump). It is built for the
// abandon mode (the M-A shape: the quarantine below the lab root), the W5
// abandon mode (the M-B shape: M-A's plus the W4 handoff stage, the exact
// delivery stage, the stopped jail's six special files, and the exact
// binding rows), the accept-loss mode (the M-C shape: r4's w3pp-e4-cold
// allowlist of 17 trees, no lab filesystem copy, an empty settled record,
// the not-archived 09a record and the receipt's accept-loss fields) or the
// success path (W6: the handoff stage, guest images small enough to have
// been copied). Two other teardowns' anchors are present and retained.

const (
	cpID    = 987
	nodeID  = 61002
	smokeID = 61001
	jailID  = 200001
	hexA    = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	// A 32-hex fleet owner and checkpoint of the success-path fixture.
	owner2 = "0f1e2d3c4b5a69788796a5b4c3d2e1f0"
	ckpt2  = "a0b1c2d3e4f5061728394a5b6c7d8e9f"
)

var errCrash = errors.New("simulated crash")

// fixtureMode selects the archive shape.
type fixtureMode int

const (
	modeAbandon  fixtureMode = iota // M-A: InstallM5W3cAbandon
	modeSuccess                     // W6: the success path
	modeW5                          // M-B: InstallM5W5Abandon, with the exact rows
	modeColdLoss                    // M-C: InstallM5W3ppColdAbandon, accept-loss route, with the exact rows
	modeW5ppp                       // M-D: InstallM5W5pppAbandon, with the exact rows and the required lab files
)

// The fixture's accept-loss values (the receipt's boot, decision digest and
// post-reboot records; the image is r4's for the installation).
const (
	lossBoot     = "c1613882-bc6d-4db9-8b52-352ee9565fe3"
	lossDecision = "689a63ccef878fecfcadfd6a852661efd22619483d953be7e062eb5d54808bf8"
	lossWhy      = "the contents of the lab image are deliberately not archived (fixture statement)"
)

// fixtureOpts adds records to the archive before the teardown's records are
// written (so they are part of what r4 recorded, not a later tamper), or
// drops the exact rows.
type fixtureOpts struct {
	lab     []node            // extra lab-fs nodes
	tree    map[string][]node // extra nodes by allowlisted source
	noExact bool
	// dropLab are lab-fs relative paths left out of the copy and of r4's
	// records (the M-D shape's required lab files, one at a time).
	dropLab []string
}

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

// shape is the renamed tree of each allowlisted source (selected
// installation), as r4's shape check and the product installer leave them.
func shape(in *m3teardown.Installation) map[string][]node {
	agent := "releases/" + in.M5.HelperA
	stage := []node{d(".", 0, 0, 0o700), d("runs", 0, 0, 0o700), fl("runs/record.json", 0, 0, 0o600, `{"completed":true}`)}
	// The W4 handoff stage as handoff-stage.sh and handoff-run.sh leave it
	// (r4 m5_fixture: the sealed tool, the config, the three target files,
	// the run's backups and receipt and the payload's output): 15 paths.
	work := "runs/" + in.M5.HandoffWork
	handoff := []node{d(".", 0, 0, 0o700), fl("checkpoint_transition_handoff.py", 0, 0, 0o400, "handoff tool"),
		fl("handoff.json", 0, 0, 0o600, `{"configs":[{"path":"/etc/agents-cloud-services/helper.json","sha256":"x"}]}`), d("target", 0, 0, 0o700),
		fl("target/"+m3teardown.NodeUnit, 0, 0, 0o644, "[Unit]\nnode B\n"), fl("target/"+m3teardown.HelperUnit, 0, 0, 0o644, "[Unit]\nhelper B\n"),
		fl("target/preflight.json", 0, 0, 0o600, `{"artifacts":[]}`), d("runs", 0, 0, 0o700), d(work, 0, 0, 0o700),
		fl(work+"/source-0", 0, 0, 0o644, "[Unit]\nnode A\n"), fl(work+"/source-1", 0, 0, 0o644, "[Unit]\nhelper A\n"), fl(work+"/source-2", 0, 0, 0o600, "{}"),
		fl(work+"/handoff.json", 0, 0, 0o600, `{"stage":"completed"}`), fl(work+".run.stdout", 0, 0, 0o600, "== receipt handoff.json\n"), fl(work+".run.stderr", 0, 0, 0o600, "")}
	delivery := stage
	if a := in.M5.Abandon; a != nil && a.Delivery != nil {
		// The exact delivery stage r4 binds (m5_abandon_w5 writeAbandonDelivery):
		// the wrapper, the inputs and each run's files: 40 paths for W5.
		delivery = []node{d(".", 0, 0, 0o700), fl("checkpoint_transition_delivery.py", 0, 0, 0o400, "delivery wrapper"), d("inputs", 0, 0, 0o700), d("runs", 0, 0, 0o700)}
		for name := range a.Delivery.Inputs {
			delivery = append(delivery, fl("inputs/"+name, 0, 0, 0o600, `{"selectors":"`+name+`"}`))
		}
		for _, r := range a.Delivery.Runs {
			w := "runs/" + r.Name
			delivery = append(delivery, d(w, 0, 0, 0o700), fl(w+"/original-unit", 0, 0, 0o600, "[Unit]\n"), fl(w+"/output.json", 0, 0, 0o600, ""),
				fl(w+"/error.txt", 0, 0, 0o600, "node agent failed\n"), fl(w+"/receipt.json", 0, 0, 0o600, `{"version":1}`),
				fl(w+".delivery.json", 0, 0, 0o600, `{"command":"`+r.Command+`"}`), fl(w+".deliver.stdout", 0, 0, 0o600, ""), fl(w+".deliver.stderr", 0, 0, 0o600, ""))
			if r.Input != "" {
				delivery = append(delivery, fl(w+"/input.json", 0, 0, 0o600, "{}"))
			}
		}
	}
	// The G4 fault record, cleared (fault-quota-set.sh and -clear.sh).
	fault := in.M5.FaultCheckpoint
	if len(in.M5.FaultSettled) != 0 {
		fault = in.M5.FaultSettled[0].Checkpoint
	}
	g4 := []node{d(".", 0, 0, 0o700), d(fault, 0, 0, 0o700)}
	for _, n := range []string{"record", "owner.fsxattr", "owner.stat", "owner.children", "set.started", "set.done", "cleared"} {
		g4 = append(g4, fl(fault+"/"+n, 0, 0, 0o644, n))
	}
	return map[string][]node{
		m3teardown.SSHDFragment:                           {fl(".", 0, 0, 0o644, m3teardown.FragmentText)},
		m3teardown.ForwardHome:                            {d(".", 0, 0, 0o755), d(".ssh", 0, 0, 0o755), fl(".ssh/authorized_keys", 0, 0, 0o644, "restrict ssh-ed25519 AAAA m5-forward\n")},
		m3teardown.WantsDir + "/" + m3teardown.CPUnit:     {{".", "link", 0, 0, 0o777, m3teardown.UnitDir + "/" + m3teardown.CPUnit}},
		m3teardown.UnitDir + "/" + m3teardown.CPUnit:      {fl(".", 0, 0, 0o644, "[Unit]\ncontrol plane\n")},
		m3teardown.UnitDir + "/" + m3teardown.NodeUnit:    {fl(".", 0, 0, 0o644, "[Unit]\nnode\n")},
		m3teardown.UnitDir + "/" + m3teardown.HelperUnit:  {fl(".", 0, 0, 0o644, "[Unit]\nhelper\n")},
		m3teardown.UnitDir + "/" + m3teardown.NetworkUnit: {fl(".", 0, 0, 0o644, "[Unit]\nnetwork\n")},
		m3teardown.ConfigRoot: {d(".", 0, 0, 0o700), fl("network.json", 0, 0, 0o600, `{"version":1}`), fl("node.json", 0, 0, 0o600, `{"node":true}`),
			fl("helper.json", 0, 0, 0o600, `{"helper":true}`), fl("ticket", 0, 0, 0o600, "ticket secret 1"),
			fl("server-ca.pem", 0, 0, 0o600, "server ca"), fl("node-ca.pem", 0, 0, 0o600, "node ca"), fl("preflight.json", 0, 0, 0o600, "{}")},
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
		in.ToolDir: {d(".", 0, 0, 0o700), fl("m5_lab02_install.py", 0, 0, 0o400, "tool"), fl("m5-forward.pub", 0, 0, 0o400, "ssh-ed25519 AAAA operator\n"),
			fl("apply-result-apply.json", 0, 0, 0o600, "{}"), fl("apply-result-replay.json", 0, 0, 0o600, "{}")},
		in.M5.DeliveryStage: delivery,
		in.M5.HandoffStage:  handoff,
		in.M5.FaultState:    g4,
		m3teardown.CADir: {d(".", 0, 0, 0o700), fl("ca-key.pem", 0, 0, 0o600, "ca key"), fl("ca.pem", 0, 0, 0o644, "server ca"),
			fl("server.csr", 0, 0, 0o644, "csr"), fl("server.pem", 0, 0, 0o644, "leaf"), fl("server.ext", 0, 0, 0o600, "ext")},
		m3teardown.MountTarget: {d(".", 0, 0, 0o700)},
		m3teardown.InstallState: {d(".", 0, 0, 0o700), fl("journal.jsonl", 0, 0, 0o600, "{}\n"), fl("data-fs.json", 0, 0, 0o400, "{}"), fl("route-account.json", 0, 0, 0o400, "{}"),
			fl("cp-prepare.json", 0, 0, 0o400, "{}"), fl("cp-start.json", 0, 0, 0o400, "{}"), fl("node-prepare.json", 0, 0, 0o400, "{}")},
	}
}

// labShape is the lab filesystem copy (relative to <data anchor>/lab-fs)
// and the paths r4 verified in place and did not copy (settled only).
func labShape(in *m3teardown.Installation) (copied []node, skipped map[string]string) {
	boot := in.BootID
	cand := "linux-images/" + in.M5.CandidateName
	copied = []node{d(".", 0, 0, 0o700), fl(m3teardown.FirecrackerName, 0, 0, 0o555, "fc"), fl(m3teardown.JailerName, 0, 0, 0o555, "jailer"),
		d("linux-images", 0, 0, 0o700), d(cand, 0, 0, 0o700),
		d("service-agent", nodeID, nodeID, 0o700), fl("service-agent/identity.json", nodeID, nodeID, 0o600, `{"key_pem":"node key"}`),
		fl("service-agent/.identity-4711", nodeID, nodeID, 0o600, `{"key_pem":"node key copy"}`),
		fl("service-agent/lock", nodeID, nodeID, 0o600, ""), fl("service-agent/revoked.json", nodeID, nodeID, 0o600, `{"node_id":"d4d897ac"}`),
		d("service-agent/guest-execs", nodeID, nodeID, 0o700), fl("service-agent/guest-execs/e1.json", nodeID, nodeID, 0o600, `{"argv":["true"]}`),
		d("service-agent/command-inbox", nodeID, nodeID, 0o700), fl("service-agent/command-inbox/c1.command.json", nodeID, nodeID, 0o600, "{}"),
		d("service-agent/qualification-history", nodeID, nodeID, 0o700), fl("service-agent/qualification-history/q.json", nodeID, nodeID, 0o600, "{}"),
		// Look-alikes, kept: not the product's names.
		fl("service-agent/certificate-recovery-"+strings.ToUpper(hexA)+".json", nodeID, nodeID, 0o600, "{}"),
		fl("service-agent/identity.json.bak", nodeID, nodeID, 0o600, "{}"),
		d("service-install", 0, 0, 0o700), fl("service-install/intent.json", 0, 0, 0o600, "{}"), fl("service-install/complete.json", 0, 0, 0o600, "{}"),
		d("service-network", 0, 0, 0o700), d("service-network/"+boot, 0, 0, 0o700), fl("service-network/"+boot+"/intent.json", 0, 0, 0o600, "{}"),
		fl("service-network/"+boot+"/complete.json", 0, 0, 0o600, "{}"), fl("service-network/"+boot+"/rollback.json", 0, 0, 0o600, "{}"),
		fl("service-network/"+boot+"/rolled-back.json", 0, 0, 0o600, "{}"),
		d("workspace", 0, nodeID, 0o750), d("workspace/fleet", 0, nodeID, 0o700), fl("workspace/fleet/"+hexA[:32]+".json", 0, nodeID, 0o600, "{}"),
		d("workspace/qualification-provenance", 0, nodeID, 0o700), fl("workspace/qualification-provenance/c.capture.json", 0, nodeID, 0o600, "{}"),
	}
	skipped = map[string]string{cand + "/root.ext4": digest([]byte("candidate root")), cand + "/data.ext4": digest([]byte("candidate data"))}
	if a := in.M5.Abandon; a != nil {
		q := a.Quarantine + "/fleet"
		o := q + "/" + a.Owner
		jail := o + "/persistent-disks/" + a.Owner + "/jails/firecracker/" + a.Owner + "/root"
		copied = append(copied, d(a.Quarantine, 0, 0, 0o700), d(q, 0, 0, 0o700), fl(q+"/"+a.Owner+".json", 0, nodeID, 0o600, "{}"),
			fl(q+"/"+a.ResumeOp+".json", 0, nodeID, 0o600, "{}"), d(o, 0, nodeID, 0o700),
			d(o+"/checkpoint-artifacts", 0, nodeID, 0o700), fl(o+"/checkpoint-artifacts/"+a.Checkpoint+".ownership.json", 0, nodeID, 0o600, "{}"),
			d(o+"/checkpoint-artifacts/"+a.Checkpoint, 0, nodeID, 0o700), fl(o+"/checkpoint-artifacts/"+a.Checkpoint+"/manifest.json", 0, nodeID, 0o600, "{}"),
			fl(o+"/checkpoint-artifacts/"+a.Checkpoint+"/state.bin", 0, nodeID, 0o600, "vmstate"),
			d(o+"/checkpoint-captures", 0, nodeID, 0o700), d(o+"/checkpoint-captures/"+a.Checkpoint, 0, nodeID, 0o700),
			fl(o+"/checkpoint-captures/"+a.Checkpoint+"/state.bin", 0, nodeID, 0o600, "vmstate"),
			d(o+"/persistent-checkpoints", 0, nodeID, 0o700), fl(o+"/persistent-checkpoints/"+a.ResumeOp+".resume-intent.json", 0, nodeID, 0o600, "{}"),
			d(o+"/persistent-disks", 0, nodeID, 0o700), d(o+"/persistent-disks/"+a.Owner, 0, nodeID, 0o700),
			d(o+"/persistent-disks/"+a.Owner+"/jails", 0, nodeID, 0o700), d(o+"/persistent-disks/"+a.Owner+"/jails/firecracker", 0, nodeID, 0o700),
			d(o+"/persistent-disks/"+a.Owner+"/jails/firecracker/"+a.Owner, 0, nodeID, 0o700), d(jail, jailID, jailID, 0o700),
			fl(jail+"/vmlinux", jailID, jailID, 0o600, "kernel"), d(jail+"/dev", jailID, jailID, 0o700))
		for _, dir := range []string{"checkpoint-artifacts", "checkpoint-captures"} {
			for name, art := range a.Artifacts {
				skipped[o+"/"+dir+"/"+a.Checkpoint+"/"+name] = art.SHA256
			}
		}
		skipped[jail+"/root.ext4"] = digest([]byte("jail root"))
		skipped[jail+"/data.ext4"] = digest([]byte("jail data"))
		if l := a.Launch; l != nil {
			// The W5‴ transition launch (the M-D shape): its prepared
			// ownership record and route in the quarantine, the target jail
			// with its payload copies verified in place (root, data,
			// checkpoint-memory.bin) and its state copy archived, and the
			// release record 02n writes in the workspace.
			op := l.Op
			work := o + "/persistent-disks/" + op
			target := work + "/jails/firecracker/" + op + "/root"
			copied = append(copied, d(o+"/persistent-ownership", 0, nodeID, 0o700),
				fl(o+"/persistent-ownership/"+a.Owner+".prepared.json", 0, nodeID, 0o600, "{}"),
				fl(o+"/persistent-ownership/"+op+".prepared.json", 0, nodeID, 0o600, `{"operation_id":"`+op+`"}`),
				fl(q+"/"+op+".json", 0, nodeID, 0o600, "{}"),
				d(work, 0, nodeID, 0o700), d(work+"/jails", 0, nodeID, 0o700), d(work+"/jails/firecracker", 0, nodeID, 0o700),
				d(work+"/jails/firecracker/"+op, 0, nodeID, 0o700), d(target, 0, nodeID, 0o700),
				fl(target+"/checkpoint-state.bin", 0, nodeID, 0o444, "checkpoint state"), fl(target+"/vmlinux", jailID, jailID, 0o600, "kernel"),
				d("workspace/persistent-network", 0, nodeID, 0o700),
				fl("workspace/persistent-network/"+op+".intent.json", 0, nodeID, 0o600, "{}"),
				fl("workspace/persistent-network/"+op+".staged.json", 0, nodeID, 0o600, "{}"),
				fl("workspace/persistent-network/"+op+".released.json", 0, nodeID, 0o600, `{"released":true}`))
			skipped[target+"/root.ext4"] = a.Artifacts["root.ext4"].SHA256
			skipped[target+"/data.ext4"] = a.Artifacts["data.ext4"].SHA256
			skipped[target+"/checkpoint-memory.bin"] = a.Artifacts["memory.bin"].SHA256
		}
		return copied, skipped
	}
	// Success path: a checkpoint capture small enough to be copied (its
	// memory image is removed), a restore jail's read-only memory image, an
	// exec result (kept guest data) and a memory look-alike (kept).
	o := "workspace/fleet/" + owner2
	jail := o + "/persistent-disks/" + owner2 + "/jails/firecracker/" + owner2 + "/root"
	copied = append(copied, d(o, 0, nodeID, 0o700), d(o+"/checkpoint-captures", 0, nodeID, 0o700), d(o+"/checkpoint-captures/"+ckpt2, 0, nodeID, 0o700),
		fl(o+"/checkpoint-captures/"+ckpt2+"/memory.bin", 0, nodeID, 0o600, "guest ram"), fl(o+"/checkpoint-captures/"+ckpt2+"/state.bin", 0, nodeID, 0o600, "vmstate"),
		fl(o+"/checkpoint-captures/"+ckpt2+"/memory.bin.sha256", 0, nodeID, 0o600, "digest"),
		d(o+"/guest-exec", 0, nodeID, 0o700), fl(o+"/guest-exec/x.result.json", 0, nodeID, 0o600, `{"stdout":"ok"}`),
		d(o+"/persistent-disks", 0, nodeID, 0o700), d(o+"/persistent-disks/"+owner2, 0, nodeID, 0o700), d(o+"/persistent-disks/"+owner2+"/jails", 0, nodeID, 0o700),
		d(o+"/persistent-disks/"+owner2+"/jails/firecracker", 0, nodeID, 0o700), d(o+"/persistent-disks/"+owner2+"/jails/firecracker/"+owner2, 0, nodeID, 0o700),
		d(jail, jailID, jailID, 0o700), fl(jail+"/checkpoint-memory.bin", 0, nodeID, 0o444, "restore ram"))
	return copied, skipped
}

// expected is the fixture's removal set, written out (lab paths relative to
// lab-fs), in archive order.
func expected(in *m3teardown.Installation) []string {
	etc, varlib, data := AnchorsOf(in.Name)[0], AnchorsOf(in.Name)[2], AnchorsOf(in.Name)[3]+"/"+labFS
	out := []string{
		etc + "/services-configuration/ticket",
		etc + "/input-configuration/ticket",
		etc + "/control-plane-configuration/private/bootstrap.token",
		etc + "/control-plane-configuration/private/database-url",
		etc + "/control-plane-configuration/private/execution.key",
		etc + "/control-plane-configuration/private/node-ca/ca-key.pem",
		etc + "/control-plane-configuration/private/server-key.pem",
		varlib + "/server-ca/ca-key.pem",
		data + "/service-agent/.identity-4711",
		data + "/service-agent/identity.json",
	}
	if acceptLoss(in) {
		// Nothing of the lab filesystem was archived.
		return out[:8]
	}
	if in.M5.Abandon == nil {
		o := data + "/workspace/fleet/" + owner2
		out = append(out, o+"/checkpoint-captures/"+ckpt2+"/memory.bin",
			o+"/persistent-disks/"+owner2+"/jails/firecracker/"+owner2+"/root/checkpoint-memory.bin")
	}
	return out
}

// expectedClasses is the fixture's removal set with each file's class.
func expectedClasses(in *m3teardown.Installation) map[string]string {
	classes := []string{"enrollment-ticket", "enrollment-ticket", "bootstrap-token", "database-url", "execution-signing-key", "node-issuer-key",
		"server-tls-key", "server-ca-key", "node-identity", "node-identity", "guest-memory-image", "guest-memory-image"}
	out := map[string]string{}
	for i, p := range expected(in) {
		out[p] = classes[i]
	}
	return out
}

// successInstall is the success-path installation (r4's
// InstallM520261120) with nothing pending: the purge reads only its layout,
// allowlist and lab bindings.
func successInstall() *m3teardown.Installation {
	in := *m3teardown.InstallM520261120
	s := *in.M5
	s.Pending = nil
	in.M5 = &s
	return &in
}

type fixture struct {
	t    *testing.T
	env  *Env
	in   *m3teardown.Installation
	held []string
	// mounts are extra mount points (fixture-relative logical paths).
	mounts []string
	fstype map[string]int64
	host   Identity
	opts   fixtureOpts
	// exact: the binding carries its exact rows (the M-B shape).
	exact bool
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

func (f *fixture) mkTree(nodes []node, at string) {
	f.t.Helper()
	for _, n := range nodes {
		p := at
		if n.rel != "." {
			p += "/" + n.rel
		}
		f.mk(n, p)
	}
	for i := len(nodes) - 1; i >= 0; i-- { // directory modes after their children exist
		if n := nodes[i]; n.kind == "dir" {
			p := at
			if n.rel != "." {
				p += "/" + n.rel
			}
			os.Chmod(f.p(p), n.mode)
		}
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

// writeArchive builds the bound installation's archive and teardown state
// and returns the Teardown binding its records give.
func (f *fixture) writeArchive(in *m3teardown.Installation) *Teardown {
	t := f.t
	m3teardown.Use(in)
	anchors := AnchorsOf(in.Name)
	state := in.Stage + "/state"
	for _, a := range anchors {
		f.mk(d(".", 0, 0, 0o700), a)
	}
	td := &Teardown{Name: "fixture", Report: "fixture", Install: in, Archived: map[string]string{},
		JournalSHA256: strings.Repeat("1", 64), DumpSHA256: digest([]byte("PGDMP"))}
	if in.M5.Abandon != nil {
		td.Abandon = in.M5.Abandon.Name
	}
	cp := m3teardown.AccountSpec{Name: m3teardown.CPUser, UID: cpID, GID: cpID, Gecos: m3teardown.CPGecos, Home: m3teardown.NoHome, Shell: m3teardown.NoLogin}
	m := m3teardown.Manifest{Version: 2, Scope: "one-run teardown", Installation: in.Name, Hostname: m3teardown.Hostname, VMUUID: m3teardown.VMUUID, BootID: in.BootID,
		Revocation: "revoked", Database: "drop", Journal: m3teardown.JournalBinding{SHA256: td.JournalSHA256, Lines: 70}, CPAccount: cp, M5: &m3teardown.M5Manifest{}}
	rc := m3teardown.Receipt{Version: 2, Scope: teardownScope, Installation: in.Name, VMUUID: m3teardown.VMUUID, BootID: in.BootID, InstallJournalSHA256: td.JournalSHA256,
		Revocation: "revoked", NodeRevoked: true, CPAccount: cp, Database: "drop", DatabaseDump: m3teardown.DumpRecord{Path: state + "/" + teardownDump, SHA256: td.DumpSHA256},
		Anchors: anchors, AccountsRemoved: []string{m3teardown.ForwardUser, m3teardown.CPUser, m3teardown.NodeUser},
		ServicesAbsent: true, InstallPathsAbsent: true, ListenerAbsent: true, ForwardingRemoved: true, LeftInPlace: map[string]string{},
		M5: &m3teardown.M5Receipt{Unmounted: true, LoopDetached: true, ImageRemoved: true, HelperClose: "clean", SecretPurge: teardownSecretPurge, DataXFSMounted: true}}
	if a := in.M5.Abandon; a != nil {
		m.M5.Abandon = &m3teardown.AbandonManifest{Name: a.Name}
		rc.M5.Abandon = &m3teardown.AbandonReceipt{Name: a.Name, Quarantine: m3teardown.RuntimeRoot + "/" + a.Quarantine}
	}
	sh := shape(in)
	for _, s := range m3teardown.Allowlist() {
		nodes := append(append([]node(nil), sh[s.Source]...), f.opts.tree[s.Source]...)
		if sh[s.Source] == nil {
			t.Fatalf("fixture has no shape for %s", s.Source)
		}
		f.mkTree(nodes, s.Target)
		inv := f.inv(s.Target)
		m.Entries = append(m.Entries, m3teardown.ManifestEntry{EntrySpec: s, Present: true, Inventory: inv})
		rc.Archived = append(rc.Archived, m3teardown.ArchivedEntry{Source: s.Source, Target: s.Target, Present: true, InventorySHA256: inventoryDigest(inv)})
		td.Archived[s.Target] = inventoryDigest(inv)
	}
	settledRaw := []byte("{}")
	if acceptLoss(in) {
		// The accept-loss route (r4 m5_cold_loss.go): nothing attached,
		// settled or copied; 09a records the image as not archived; the
		// data anchor holds its owner record only.
		loss := &m3teardown.LossManifest{Image: in.M5.Image, Stat: Record{Kind: "file", Device: 64784, Inode: 4154469, Mode: 0o600, Size: 68719476736},
			CtimeNs: 1795854863981407, MtimeNs: 1795854863981407, NotArchived: lossWhy, DecisionSHA256: lossDecision} // µs-scale: exact through rewrite's float64
		cold := &m3teardown.ColdManifest{BootID: lossBoot, InstallBootID: in.BootID, Loss: loss, RunSSHD: "recreated"}
		m.M5.Cold, m.BootID = cold, lossBoot
		rcCold := *cold
		rc.M5.Cold, rc.BootID = &rcCold, lossBoot
		rc.M5.Unmounted, rc.M5.LoopDetached, rc.M5.HelperClose = false, false, "never-started-after-reboot"
		rc.M5.RunSSHDRecreated, rc.RunningServicesAdded = []string{"plan"}, []string{"fwupd.service"}
		rc.M5.Abandon.Quarantine = ""
		rc.M5.LabArchive = m3teardown.LabArchive{NotArchived: loss.Image, NotArchivedWhy: lossWhy, LossDecisionSHA256: lossDecision, VerifiedInPlace: map[string]string{}}
		td.Loss = &Loss{Image: loss.Image, DecisionSHA256: lossDecision, BootID: lossBoot, HelperClose: "never-started-after-reboot", RunSSHDRecreated: []string{"plan"},
			RunningServicesAdded: []string{"fwupd.service"}}
		if f.exact {
			td.Exact = &Exact{VerifiedInPlace: map[string]string{}, Removals: expectedClasses(in), KeptSecretLike: []string{}}
		}
	} else {
		// The lab filesystem copy and its settled record (other inodes: the
		// lab filesystem was another filesystem) with the skipped images.
		copied, skipped := labShape(in)
		copied = append(copied, f.opts.lab...)
		if len(f.opts.dropLab) != 0 {
			var kept []node
			for _, n := range copied {
				if !contains(f.opts.dropLab, n.rel) {
					kept = append(kept, n)
				}
			}
			copied = kept
		}
		target := anchors[3] + "/" + labFS
		f.mkTree(copied, target)
		live := f.inv(target)
		settled := Inventory{}
		la := m3teardown.LabArchive{Target: target, InventorySHA256: labDigest(live), VerifiedInPlace: skipped}
		for k, r := range live {
			r.Device, r.Inode = 4242, r.Inode+1000000
			settled[k] = r
			switch {
			case k == ".":
			case r.Kind == "dir":
				la.Dirs++
			default:
				la.Files++
				la.Bytes += r.Size
			}
		}
		for k, sha := range skipped {
			settled[k] = Record{Kind: "file", Device: 4242, Inode: uint64(len(settled)) + 9000000, UID: 0, GID: nodeID, Mode: 0o600, Size: 1 << 30, SHA256: sha}
		}
		if a := in.M5.Abandon; a != nil {
			jail := a.Quarantine + "/fleet/" + a.Owner + "/persistent-disks/" + a.Owner + "/jails/firecracker/" + a.Owner + "/root/"
			la.SpecialNotCopied = []m3teardown.SpecialFile{{Path: jail + "api.socket", Kind: "unix_socket", Device: 4242, Inode: 77, UID: jailID, GID: jailID, Mode: 0o700, Links: 1}}
			if a.Delivery != nil {
				// The stopped jail's six entries as M-B's receipt lists them.
				for i, sp := range []struct {
					rel, kind    string
					mode         uint32
					major, minor uint32
				}{{"dev/kvm", "char_device", 0o600, 10, 232}, {"dev/net/tun", "char_device", 0o600, 10, 200}, {"dev/urandom", "char_device", 0o600, 1, 9},
					{"dev/userfaultfd", "char_device", 0o600, 10, 257}, {"vsock.sock", "unix_socket", 0o700, 0, 0}} {
					la.SpecialNotCopied = append(la.SpecialNotCopied, m3teardown.SpecialFile{Path: jail + sp.rel, Kind: sp.kind, Device: 4242, Inode: uint64(78 + i),
						UID: jailID, GID: jailID, Mode: sp.mode, Links: 1, Major: sp.major, Minor: sp.minor})
				}
			}
		}
		td.LabArchive = LabArchive{SHA256: la.InventorySHA256, Files: la.Files, Dirs: la.Dirs, Bytes: la.Bytes}
		if f.exact {
			x := &Exact{VerifiedInPlace: map[string]string{}, SpecialFiles: append([]m3teardown.SpecialFile(nil), la.SpecialNotCopied...),
				Removals: expectedClasses(in), KeptSecretLike: []string{labPath(in, "service-agent/identity.json.bak")}}
			for k, v := range skipped {
				x.VerifiedInPlace[k] = v
			}
			if a := in.M5.Abandon; a != nil && a.Launch != nil {
				x.RequiredLabFiles = requiredLabOf(in)
			}
			td.Exact = x
		}
		rc.M5.LabArchive = la
		settledRaw, _ = json.Marshal(map[string]Inventory{m3teardown.RuntimeRoot: settled})
	}
	for _, p := range []string{m3teardown.LabRoot, in.Stage, state, state + "/steps"} {
		f.mk(d(".", 0, 0, 0o700), p)
	}
	f.mk(fl(".", 0, 0, 0o600, ""), state+"/"+teardownLock)
	f.mk(fl(".", 0, 0, 0o400, "PGDMP"), state+"/"+teardownDump)
	td.ManifestSHA256 = f.writeRecord(state+"/"+teardownManifest, m)
	rc.ManifestSHA256 = td.ManifestSHA256
	td.ReceiptSHA256 = f.writeRecord(state+"/"+teardownReceipt, rc)
	f.writeRecord(state+"/"+teardownSettledStep, teardownStep{td.ManifestSHA256, teardownStepSettled, settledRaw})
	labRaw, _ := json.Marshal(rc.M5.LabArchive)
	f.writeRecord(state+"/"+teardownLabStep, teardownStep{td.ManifestSHA256, teardownStepLab, labRaw})
	f.writeRecord(state+"/steps/09d-image-remove.done.json", teardownStep{td.ManifestSHA256, "09d-image-remove", json.RawMessage(`{"data_free_bytes_before":1}`)})
	owner := map[string]string{"archive_id": in.Name, "manifest_sha256": td.ManifestSHA256}
	for _, a := range anchors {
		f.writeRecord(a+"/"+teardownAnchorOwner, owner)
	}
	return td
}

// retainedNames are the two other teardowns' anchors the fixture writes.
var retainedNames = []string{"/etc/.agents-cloud-recovery-m3-20261118", m3teardown.DataRoot + "/.recovery-m3-20261119"}

func testEnv(root string, f *fixture) *Env {
	return &Env{Root: root,
		Identity: func() (Identity, error) { return f.host, nil },
		FSType: func(p string) (int64, error) {
			for k, v := range f.fstype {
				if under(p, f.p(k)) {
					return v, nil
				}
			}
			if under(p, f.p(m3teardown.DataRoot)) {
				return FSXFS, nil
			}
			return FSExt4, nil
		},
		Mounts: func() ([]string, error) {
			out := []string{"/", root}
			for _, m := range f.mounts {
				out = append(out, f.p(m))
			}
			return out, nil
		},
		Holders: func(dev, ino uint64) ([]int, error) {
			for _, p := range f.held {
				var st = mustLstat(p)
				if uint64(st.Dev) == dev && st.Ino == ino {
					return []int{4242}, nil
				}
			}
			return openHolders(dev, ino)
		},
	}
}

// newFixture builds an archive (abandon or success path) with its teardown
// state, two retained anchors and the operator's purge stage, and binds the
// Env to the fixture's teardown records.
func newFixture(t *testing.T, abandon bool) *fixture {
	t.Helper()
	if abandon {
		return newFixtureWith(t, modeAbandon, fixtureOpts{})
	}
	return newFixtureWith(t, modeSuccess, fixtureOpts{})
}

func newFixtureMode(t *testing.T, m fixtureMode) *fixture {
	t.Helper()
	return newFixtureWith(t, m, fixtureOpts{})
}

func newFixtureWith(t *testing.T, m fixtureMode, o fixtureOpts) *fixture {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root required for ownership fixtures; run in the bounded Linux container")
	}
	t.Cleanup(func() { m3teardown.Use(m3teardown.Current) })
	root := t.TempDir()
	os.Chmod(root, 0o755)
	f := &fixture{t: t, host: Identity{m3teardown.Hostname, m3teardown.VMUUID, "boot-1"}, fstype: map[string]int64{}}
	f.env = testEnv(root, f)
	for _, p := range []string{"/etc", "/opt", "/var", "/var/lib", m3teardown.DataRoot, "/etc/systemd", "/etc/ssh"} {
		f.mk(d(".", 0, 0, 0o755), p)
	}
	f.in = successInstall()
	switch m {
	case modeAbandon:
		f.in = m3teardown.InstallM5W3cAbandon
	case modeW5:
		f.in = m3teardown.InstallM5W5Abandon
	case modeColdLoss:
		f.in = m3teardown.InstallM5W3ppColdAbandon
	case modeW5ppp:
		f.in = m3teardown.InstallM5W5pppAbandon
	}
	f.opts = o
	// The accept-loss binding always carries its exact rows (check).
	f.exact = ((m == modeW5 || m == modeW5ppp) && !o.noExact) || m == modeColdLoss
	f.env.Teardown = &Teardown{Install: f.in}
	td := f.writeArchive(f.in)
	f.env.Teardown = td
	// Other teardowns' anchors (retained), one with secrets of its own.
	f.mkTree([]node{d(".", 0, 0, 0o700), d("control-plane-configuration", 0, 0, 0o700), fl("control-plane-configuration/execution.key", 0, 0, 0o600, "old key")}, retainedNames[0])
	f.mkTree([]node{d(".", 0, 0, 0o700), fl("unreadable", 0, 0, 0o000, "x")}, retainedNames[1])
	f.mk(d(".", 0, 0, 0o700), td.Stage())
	return f
}

func mustLstat(p string) (st struct {
	Dev uint64
	Ino uint64
}) {
	s, err := lstat(p)
	if err == nil {
		st.Dev, st.Ino = uint64(s.Dev), s.Ino
	}
	return st
}

func (f *fixture) td() *Teardown { return f.env.Teardown }

func (f *fixture) plan() (string, *Plan, error) {
	return f.env.Plan(context.Background(), PlanOptions{ManifestSHA256: f.td().ManifestSHA256, Anchors: AnchorsOf(f.in.Name)})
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

// snapshot is every anchor's (bound and retained) full inventory and the
// teardown state's.
func (f *fixture) snapshot() map[string]Inventory {
	f.t.Helper()
	out := map[string]Inventory{}
	for _, a := range append(AnchorsOf(f.in.Name), retainedNames...) {
		if ok, _ := exists(f.p(a)); ok {
			out[a] = f.inv(a)
		}
	}
	out[f.td().TeardownState()] = f.inv(f.td().TeardownState())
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

// rewrite replaces a teardown record (state-relative) with edit applied to
// its decoded JSON and returns the new sha256.
func (f *fixture) rewrite(name string, edit func(map[string]any)) string {
	f.t.Helper()
	p := f.td().TeardownState() + "/" + name
	raw, err := os.ReadFile(f.p(p))
	if err != nil {
		f.t.Fatal(err)
	}
	var v map[string]any
	if err = json.Unmarshal(raw, &v); err != nil {
		f.t.Fatal(err)
	}
	edit(v)
	return f.writeRecord(p, v)
}

func labPath(in *m3teardown.Installation, rel string) string {
	return AnchorsOf(in.Name)[3] + "/" + labFS + "/" + rel
}

func (f *fixture) secret(rel string) string { return labPath(f.in, rel) }

// requiredLabOf is the M-D shape's two required lab files (as MD binds
// them): the transition's prepared ownership record in the quarantine and
// the release record 02n writes.
func requiredLabOf(in *m3teardown.Installation) []string {
	a := in.M5.Abandon
	return []string{a.Quarantine + "/fleet/" + a.Owner + "/persistent-ownership/" + a.Launch.Op + ".prepared.json",
		"workspace/persistent-network/" + a.Launch.Op + ".released.json"}
}
