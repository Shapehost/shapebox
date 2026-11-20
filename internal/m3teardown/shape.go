package m3teardown

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

// rule is the required identity of one path in a tool-created tree. Mode is
// exact unless Max is set, in which case it is the most permissive allowed
// mode (for files created by openssl or vmctl rather than by the tool).
type rule struct {
	Kind     string
	UID, GID uint32
	Mode     uint32
	Max      bool
	SHA256   string
	Prefix   string
	Optional bool
}

const workspaceRel = "workspace"

func dir(uid, gid, mode uint32) rule  { return rule{Kind: "dir", UID: uid, GID: gid, Mode: mode} }
func file(uid, gid, mode uint32) rule { return rule{Kind: "file", UID: uid, GID: gid, Mode: mode} }
func pinned(r rule, sha string) rule  { r.SHA256 = sha; return r }
func upTo(r rule) rule                { r.Max = true; return r }

// toolShapes is the exact tree of every tool-created entry, derived from the
// install tool and bound to its receipts. Product-created children are named
// explicitly (service-plan.json, the node issuer and the bootstrap token).
func toolShapes(rc *Receipts) map[string]map[string]rule {
	const root = 0
	in := rc.Node.Inputs
	cpUID, cpGID := rc.CP.Account.UID, rc.CP.Account.GID
	lay := selected.layout()
	key := file(root, root, selected.ToolKeyMode)
	if selected.ToolKeySHA256 != "" {
		key = pinned(key, selected.ToolKeySHA256)
	}
	shapes := map[string]map[string]rule{
		SSHDFragment: {".": pinned(file(root, root, 0o644), FragmentSHA256)},
		ForwardHome: {
			".":                    dir(root, root, 0o755),
			".ssh":                 dir(root, root, 0o755),
			".ssh/authorized_keys": pinned(file(root, root, 0o644), rc.Route.AuthorizedKey),
		},
		UnitDir + "/" + CPUnit: {".": pinned(file(root, root, 0o644), CPUnitSHA256)},
		CPEtc: {
			".":                          dir(root, cpGID, 0o750),
			"control-plane.json":         pinned(file(root, cpGID, 0o640), rc.CP.Config),
			"server-ca.pem":              pinned(file(root, root, 0o644), rc.CP.ServerCA),
			"node-ca.pem":                pinned(file(root, root, 0o644), rc.CP.NodeCA),
			"private":                    dir(cpUID, cpGID, 0o700),
			"private/database-url":       file(cpUID, cpGID, 0o600),
			"private/server.pem":         pinned(file(cpUID, cpGID, 0o600), rc.CP.ServerCert),
			"private/server-key.pem":     file(cpUID, cpGID, 0o600),
			"private/node-ca":            dir(cpUID, cpGID, 0o700),
			"private/node-ca/ca.pem":     pinned(file(cpUID, cpGID, 0o600), rc.CP.NodeCA),
			"private/node-ca/ca-key.pem": file(cpUID, cpGID, 0o600),
			"private/execution.key":      upTo(file(cpUID, cpGID, 0o600)),
			"private/bootstrap.token":    file(cpUID, cpGID, 0o600),
		},
		CPOpt: {
			".":                 dir(root, root, 0o755),
			"bin":               dir(root, root, 0o755),
			"bin/control-plane": pinned(file(root, root, 0o755), ControlPlaneSHA256),
			"bin/vmctl":         pinned(file(root, root, 0o755), VMCTLSHA256),
		},
		CADir: {
			".":          dir(root, root, 0o700),
			"ca-key.pem": upTo(file(root, root, 0o600)),
			"ca.pem":     upTo(file(root, root, 0o644)),
			"server.csr": upTo(file(root, root, 0o644)),
			"server.pem": pinned(upTo(file(root, root, 0o644)), rc.CP.ServerCert),
			"server.ext": file(root, root, 0o600),
		},
		InputEtc: {
			".":                  dir(root, root, 0o700),
			"server-ca.pem":      pinned(file(root, root, 0o644), in["server-ca.pem"]),
			"node-ca.pem":        pinned(file(root, root, 0o644), in["node-ca.pem"]),
			"ticket":             file(root, root, 0o600),
			"node.json":          pinned(file(root, root, 0o600), in["node.json"]),
			"preflight.json":     pinned(file(root, root, 0o600), in["preflight.json"]),
			"runtime-trust.json": pinned(file(root, root, 0o600), in["runtime-trust.json"]),
			"smoke-profile.json": pinned(file(root, root, 0o600), in["smoke-profile.json"]),
			"services.json":      pinned(file(root, root, 0o600), in["services.json"]),
			"service-plan.json":  func() rule { r := upTo(file(root, root, 0o644)); r.Prefix = ServicePlanPrefix; return r }(),
		},
		InputOpt: {
			".":          dir(root, root, 0o755),
			"node-agent": pinned(file(root, root, 0o755), NodeAgentSHA256),
		},
		RuntimeRoot: {
			".":             dir(root, root, 0o700),
			workspaceRel:    upTo(dir(root, root, 0o750)),
			FirecrackerName: pinned(file(root, root, 0o555), FirecrackerSHA256),
			JailerName:      pinned(file(root, root, 0o555), JailerSHA256),
		},
		ToolDir: {
			".":              dir(root, root, 0o700),
			lay.ToolName:     pinned(file(root, root, 0o400), ToolSHA256),
			lay.KeyName:      key,
			lay.ToolTestName: func() rule { r := pinned(file(root, root, 0o400), ToolTestSHA256); r.Optional = true; return r }(),
		},
		InstallState: {
			".":                  dir(root, root, 0o700),
			"journal.jsonl":      file(root, root, 0o600),
			"route-account.json": file(root, root, 0o400),
			"cp-prepare.json":    file(root, root, 0o400),
			"cp-start.json":      file(root, root, 0o400),
			"node-prepare.json":  file(root, root, 0o400),
		},
	}
	if m5() != nil {
		// G3: data-fs writes the first receipt; node-apply.sh keeps both
		// service-apply results in the tool directory; the runtime root is
		// the lab filesystem, bound by m5CheckLabFS instead.
		shapes[InstallState]["data-fs.json"] = file(root, root, 0o400)
		shapes[ToolDir]["apply-result-apply.json"] = file(root, root, 0o600)
		shapes[ToolDir]["apply-result-replay.json"] = file(root, root, 0o600)
		delete(shapes, RuntimeRoot)
	}
	return shapes
}

// workspacePolicy: the helper-owned runtime workspace may hold root, the
// service account, the smoke UID and the runtime range, nothing else.
func (e *Env) workspacePolicy() ownerPolicy {
	ids := map[uint32]bool{e.RootUID: true, NodeUID: true, SmokeUID: true}
	return ownerPolicy{uids: ids, gids: map[uint32]bool{e.RootGID: true, NodeGID: true, SmokeUID: true}, runtime: true}
}

func (e *Env) mapID(id uint32, rootID uint32) uint32 {
	if id == 0 {
		return rootID
	}
	return id
}

// checkShape requires a tool-created inventory to be exactly its rule set.
func (e *Env) checkShape(source string, inv Inventory, rules map[string]rule) error {
	keys := make([]string, 0, len(inv))
	for k := range inv {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, rel := range keys {
		r := inv[rel]
		if source == RuntimeRoot && strings.HasPrefix(rel, workspaceRel+"/") {
			if !e.workspacePolicy().allowed(r) || (r.Kind != "file" && r.Kind != "dir") {
				return fmt.Errorf("unexpected runtime workspace owner or kind at %s/%s", source, rel)
			}
			continue
		}
		want, ok := rules[rel]
		if !ok {
			return fmt.Errorf("unexpected path in tool-created tree: %s/%s", source, rel)
		}
		uid, gid := e.mapID(want.UID, e.RootUID), e.mapID(want.GID, e.RootGID)
		if source == RuntimeRoot && rel == workspaceRel && (r.GID == NodeGID) {
			gid = NodeGID
		}
		modeOK := r.Mode == want.Mode
		if want.Max {
			modeOK = r.Mode&^want.Mode == 0
		}
		if r.Kind != want.Kind || r.UID != uid || r.GID != gid || !modeOK {
			return fmt.Errorf("tool-created path identity differs: %s/%s (%s %d:%d %o)", source, rel, r.Kind, r.UID, r.GID, r.Mode)
		}
		if (want.SHA256 != "" && r.SHA256 != want.SHA256) || !strings.HasPrefix(r.SHA256, want.Prefix) {
			return fmt.Errorf("tool-created file content differs: %s/%s", source, rel)
		}
	}
	for rel, want := range rules {
		if _, ok := inv[rel]; !ok && !want.Optional {
			return fmt.Errorf("tool-created path missing: %s/%s", source, rel)
		}
	}
	return nil
}

// checkUploadedKey requires the uploaded public key (mode and, when pinned,
// bytes per the installation: toolShapes) to be the single
// ed25519 key that authorized_keys restricts.
func (e *Env) checkUploadedKey() error {
	pub, err := e.readSmall(ToolDir + "/" + selected.layout().KeyName)
	if err != nil {
		return err
	}
	f := strings.Fields(strings.TrimSpace(string(pub)))
	if (len(f) != 2 && len(f) != 3) || f[0] != "ssh-ed25519" || strings.Count(strings.TrimSpace(string(pub)), "\n") != 0 {
		return errors.New("uploaded public key is not one ssh-ed25519 key")
	}
	raw, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil || len(raw) != 51 {
		return errors.New("uploaded public key is malformed")
	}
	line := fmt.Sprintf("restrict,port-forwarding,permitopen=\"127.0.0.1:%d\",command=\"/usr/bin/false\" ssh-ed25519 %s %s\n", CPPort, f[1], selected.layout().KeyComment)
	got, err := e.readSmall(ForwardHome + "/.ssh/authorized_keys")
	if err != nil {
		return err
	}
	if string(got) != line {
		return errors.New("authorized_keys is not the restricted line for the uploaded key")
	}
	return nil
}

// readSmall reads a bounded regular file without following a final link.
func (e *Env) readSmall(logical string) ([]byte, error) {
	r, err := e.fileRecord(logical, anyOwner())
	if err != nil {
		return nil, err
	}
	return e.readSmallBounded(logical, r)
}

// readSmallBounded reads exactly the recorded file and refuses a change.
func (e *Env) readSmallBounded(logical string, r Record) ([]byte, error) {
	if r.Kind != "file" || r.Size > maxPrivateJSON {
		return nil, fmt.Errorf("file exceeds bound: %s", logical)
	}
	f, err := openNoFollow(e.path(logical))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, r.Size+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) != r.Size || digest(b) != r.SHA256 {
		return nil, fmt.Errorf("file changed while reading: %s", logical)
	}
	return b, nil
}
