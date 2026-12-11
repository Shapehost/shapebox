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
	var lane *Object
	if len(owners) == 0 {
		for _, c := range rootChildren {
			if c == "qualification" && p.cp.Enrollment == EnrollmentNeverEnrolled {
				if lane = p.initialQualificationLane(ws); lane == nil {
					return
				}
				continue
			}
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
	if lane != nil {
		p.objects[lane.Path] = *lane
	}
	p.retained = append(p.retained, Retained{Object: ws, Reason: "runtime workspace retained until the data-retention decision (Q1)"})
}

// initialQualificationLane attributes the qualification lane directory of a
// never-enrolled install (no node identity, so no node agent ever sent the
// helper a request). The helper's first start creates it, before serving
// anything: EnableQualificationLane -> laneWorkspace mkdirs
// WORKSPACE/qualification 0700 (internal/hostruntime/qualification_lane.go),
// as the helper unit's User=root Group=61002, and writes nothing in it. Every
// record, run and operations directory below it comes only from a
// qualification smoke, lookup or fence, which needs a node request. An
// accepted qualification is such a record, so a never-enrolled host has none.
//
// The rule accepts exactly that shape and nothing else: a directory, not a
// symlink (the walk already refused one), on the workspace device, mode 0700,
// owner root, group the service group (the helper unit's group), and no
// entry at all (read from the opened directory; the link count is not used,
// btrfs reports 1 for every directory). Any other shape keeps
// the plan unapplicable with qualification_lane_not_initial. The directory
// is observed below the pinned workspace descriptor (lookup: ancestors
// root-owned, fstatat without following, opened O_NOFOLLOW with its inode
// re-checked), and its identity is bound into the plan, so apply's rebuild
// refuses a lane that changed after review (plan_changed).
//
// It is retained with the workspace (Q1); teardown removes nothing in the
// workspace. A node with an identity (enrolled, or unreadable) never reaches
// this rule: its lane still needs an inventory request.
func (p *planner) initialQualificationLane(ws string) *Object {
	path := ws + "/qualification"
	o, err := p.fs.lookup(path)
	if err != nil {
		p.refuse(path, ReasonQualificationLaneNotInitial, "")
		return nil
	}
	defer o.close()
	var wsStat unix.Stat_t
	if unix.Fstat(o.parent, &wsStat) != nil {
		p.refuse(path, ReasonQualificationLaneNotInitial, "")
		return nil
	}
	st := o.st
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Dev != wsStat.Dev || st.Mode&07777 != 0700 || st.Uid != p.env.RootUID || st.Gid != p.env.ServiceGID {
		p.refuse(path, ReasonQualificationLaneNotInitial, kindOf(st.Mode))
		return nil
	}
	names, err := o.names(1)
	if err != nil || len(names) != 0 {
		p.refuse(path, ReasonQualificationLaneNotInitial, "directory")
		return nil
	}
	return &Object{Path: path, Class: ClassRuntime, Evidence: "never enrolled: empty qualification lane directory as the helper's first start creates it (0700 root:service group, no record); retained with the workspace (Q1)", State: "present", Disposition: DispositionRetain, Identity: identityOf(st)}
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
