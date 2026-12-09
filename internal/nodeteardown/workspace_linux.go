//go:build linux

package nodeteardown

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"path"
	"path/filepath"
	"strings"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"golang.org/x/sys/unix"
)

// Slice T2: R attribution of the runtime workspace (§3.2). The workspace is
// attributed when it is absent, or when the installer's drain verifier
// passes and every path belongs to a family the reboot inventory reader
// accepts. Owners additionally need the reader itself to accept the root,
// which needs an operator-supplied request (its owner claims come from the
// control plane). An attributed workspace is retained (Q1 data retention).

const maxWorkspaceDepth = 8

func (p *planner) classifyWorkspace() {
	if p.ip.SmokeProfile == nil {
		return
	}
	profilePath := serviceinstall.TeardownConfigRoot + "/smoke-profile.json"
	raw := p.profileBytes(profilePath, *p.ip.SmokeProfile)
	if raw == nil {
		p.refuse(profilePath, ReasonWorkspaceProfile, "")
		return
	}
	var profile hostruntime.Profile
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&profile) != nil || d.Decode(&struct{}{}) != io.EOF || !cleanAbs(profile.Workspace) || profile.Workspace == "/" {
		p.refuse(profilePath, ReasonWorkspaceProfile, "")
		return
	}
	ws := profile.Workspace
	for _, top := range []string{p.layout.DataDir, p.layout.Journal, p.layout.State, p.layout.NetworkJournal, serviceinstall.TeardownConfigRoot, serviceinstall.TeardownReleaseRoot, serviceinstall.TeardownMountTarget, serviceinstall.TeardownUnitDir} {
		if top == "" {
			continue
		}
		if ws == top || strings.HasPrefix(ws, top+"/") && top != p.layout.DataDir || strings.HasPrefix(top, ws+"/") {
			p.refuse(ws, ReasonWorkspaceOverlap, "")
			return
		}
	}
	o, err := p.fs.lookup(ws)
	if errors.Is(err, errAbsent) {
		p.objects[ws] = Object{Path: ws, Class: ClassRuntime, Evidence: "runtime workspace absent", State: "not_created", Disposition: DispositionNone}
		return
	}
	if err != nil {
		p.refuse(ws, ReasonUnsafeAncestor, "")
		return
	}
	id := identityOf(o.st)
	kind := o.kind()
	o.close()
	if kind != "directory" {
		p.refuse(ws, unsafeReason(kind), kind)
		return
	}
	if p.env.Drain == nil {
		p.refuse(ws, ReasonDrainUnverified, "")
		return
	}
	resolved := profile
	resolved.Workspace = filepath.Join(p.env.Root, ws)
	if err := p.env.Drain(p.ctx, resolved); err != nil {
		switch {
		case errors.Is(err, serviceinstall.ErrUpgradeCheckpointDependency):
			p.refuse(ws, ReasonCheckpointDependency, "")
		case errors.Is(err, serviceinstall.ErrUpgradeRuntimeNotDrained):
			p.refuse(ws, ReasonRuntimeNotDrained, "")
		default:
			p.refuse(ws, ReasonDrainUnverified, "")
		}
		return
	}
	owners, rootChildren, ok := p.workspaceFamilies(ws)
	if !ok {
		return
	}
	evidence := "drain verifier passed; every path in a family the inventory reader accepts; no owners"
	if len(owners) == 0 {
		for _, c := range rootChildren {
			if c != "runtime-base-profile.json" && c != "fleet" && c != "persistent-network" {
				p.refuse(ws+"/"+c, ReasonInventoryRequired, "")
				return
			}
		}
	} else {
		q := p.env.InventoryRequest
		if q == nil || p.env.Inventory == nil {
			p.refuse(ws, ReasonInventoryRequired, "")
			return
		}
		if q.FleetProfile.Workspace != ws {
			p.refuse(ws, ReasonInventoryRequestMismatch, "")
			return
		}
		graph, err := p.env.Inventory(p.ctx, *q)
		if err != nil {
			var refusal *hostruntime.RecoveryInventoryRefusal
			var version *hostruntime.RebootVersionRefusal
			if errors.As(err, &refusal) {
				object := ws
				if refusal.Path != "" {
					object = ws + "/" + refusal.Path
				}
				p.refuse(object, refusal.Reason, "")
			} else if errors.As(err, &version) {
				// The reader's step 2 gate (multi-generation reboot
				// contract §7): a version 3 request is refused before any
				// root access. Keep its typed reason, as the inspector does.
				p.refuse(ws, version.Reason, "")
			} else {
				p.refuse(ws, ReasonInventoryRefused, "")
			}
			return
		}
		graphSHA := graph.SHA256()
		if graphSHA == "" || !sha256Text(p.env.InventoryRequestSHA256) {
			p.refuse(ws, ReasonInventoryRefused, "")
			return
		}
		evidence = "drain verifier passed; inventory reader accepted the root: request sha256 " + p.env.InventoryRequestSHA256 + ", graph sha256 " + graphSHA
	}
	p.objects[ws] = Object{Path: ws, Class: ClassRuntime, Evidence: evidence, State: "present", Disposition: DispositionRetain, Identity: id}
	p.retained = append(p.retained, Retained{Object: ws, Reason: "runtime workspace retained until the data-retention decision (Q1)"})
}

// profileBytes reads the smoke profile from the installed copy or the
// operator source, whichever is present with the pinned hash.
func (p *planner) profileBytes(installed string, pin serviceinstall.Pin) []byte {
	for _, candidate := range []string{installed, pin.Path} {
		o, err := p.fs.lookup(candidate)
		if err != nil {
			continue
		}
		if o.st.Mode&unix.S_IFMT != unix.S_IFREG || o.st.Uid != p.env.RootUID || o.st.Mode&0022 != 0 {
			o.close()
			continue
		}
		b, err := o.readAll(maxConfigFile)
		o.close()
		if err == nil && sum(b) == pin.SHA256 {
			return b
		}
	}
	return nil
}

// workspaceFamilies walks the workspace read-only and refuses, by the
// inventory reader's own name table, every path in a family it does not
// accept. It returns the owner directories and the root children.
func (p *planner) workspaceFamilies(ws string) ([]string, []string, bool) {
	fd, err := p.fs.openDir(ws)
	if err != nil {
		p.refuse(ws, ReasonUnsafeAncestor, "")
		return nil, nil, false
	}
	defer unix.Close(fd)
	var rootStat unix.Stat_t
	if unix.Fstat(fd, &rootStat) != nil {
		p.refuse(ws, ReasonWorkspaceBound, "")
		return nil, nil, false
	}
	ok := true
	count := 0
	var owners, rootChildren []string
	var walk func(fd int, rel string, depth int)
	walk = func(fd int, rel string, depth int) {
		if depth > maxWorkspaceDepth || p.ctx.Err() != nil {
			p.refuse(ws+"/"+rel, ReasonWorkspaceBound, "")
			ok = false
			return
		}
		names, err := dirNames(fd, maxTreeEntries)
		if err != nil {
			p.refuse(ws+"/"+rel, ReasonWorkspaceBound, "")
			ok = false
			return
		}
		for _, n := range names {
			count++
			if count > maxTreeEntries {
				p.refuse(ws, ReasonWorkspaceBound, "")
				ok = false
				return
			}
			child := path.Join(rel, n)
			if rel == "" {
				rootChildren = append(rootChildren, n)
			}
			if verdict := hostruntime.RecoveryInventoryPathVerdict(child); verdict != nil {
				reason := ReasonInventoryRefused
				var refusal *hostruntime.RecoveryInventoryRefusal
				if errors.As(verdict, &refusal) {
					reason = refusal.Reason
				}
				p.refuse(ws+"/"+child, reason, "")
				ok = false
				continue
			}
			var st unix.Stat_t
			if unix.Fstatat(fd, n, &st, unix.AT_SYMLINK_NOFOLLOW) != nil {
				p.refuse(ws+"/"+child, ReasonWorkspaceBound, "")
				ok = false
				continue
			}
			switch st.Mode & unix.S_IFMT {
			case unix.S_IFREG:
			case unix.S_IFDIR:
				if st.Dev != rootStat.Dev {
					p.refuse(ws+"/"+child, ReasonContentMount, "directory")
					ok = false
					continue
				}
				if rel == "fleet" {
					owners = append(owners, n)
				}
				sub, err := unix.Openat(fd, n, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
				if err != nil {
					p.refuse(ws+"/"+child, ReasonWorkspaceBound, "directory")
					ok = false
					continue
				}
				walk(sub, child, depth+1)
				unix.Close(sub)
			case unix.S_IFLNK:
				p.refuse(ws+"/"+child, ReasonSymlink, "symlink")
				ok = false
			default:
				p.refuse(ws+"/"+child, ReasonContentSpecial, kindOf(st.Mode))
				ok = false
			}
		}
	}
	walk(fd, "", 0)
	return owners, rootChildren, ok
}

func sha256Text(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
