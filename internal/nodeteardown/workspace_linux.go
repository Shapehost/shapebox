//go:build linux

package nodeteardown

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"golang.org/x/sys/unix"
)

// Slice T2: R attribution of the runtime workspace (§3.2). The workspace is
// attributed when it is absent, or when the installer's drain verifier
// passes and every path belongs to a family the reboot inventory reader
// accepts. An attributed workspace is retained in place (Q1 data
// retention): teardown never moves, archives or deletes a byte in it.
//
// Owners, an enrolled node's qualification lane and its provenance captures
// are attributed without an inventory request (R8 drill finding P4, design
// docs/design/teardown-inventory-request.md option C), with two local
// checks on top of the drain verifier: each of those directories has the
// shape its writer leaves, and under the decision record's
// typed_teardown_completed (or with no decision) every owner is a completed
// ordinary delete or verified isolated warm checkpoint delete. Such a
// workspace object carries AttributionDrainVerifiedRetained. It is
// retained and never purged on this
// attribution (PurgeMayRemove, Plan.checkRetention). A stale or forged
// local record can therefore only make the plan retain the workspace,
// never delete it. An operator-supplied request is still read when given,
// and it is the only way to attribute a root child that needs the reader's
// content checks (for example snapshot-exports).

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
	owners, rootChildren, tree, ok := p.workspaceFamilies(ws)
	if !ok {
		return
	}
	// Root children the drain-verified rule cannot attribute: only the
	// reader's content checks can (for example snapshot-exports). A
	// never-enrolled install has no provenance capture (renewal needs a
	// node identity), so it stays here too.
	var readerOnly []string
	for _, c := range rootChildren {
		switch c {
		case "runtime-base-profile.json", "fleet", "persistent-network", "qualification":
		case "qualification-provenance":
			if p.cp.Enrollment == EnrollmentNeverEnrolled {
				readerOnly = append(readerOnly, c)
			}
		default:
			readerOnly = append(readerOnly, c)
		}
	}
	if q := p.env.InventoryRequest; q != nil && (len(owners) > 0 || len(readerOnly) > 0) {
		paired := slices.Contains(rootChildren, "paired-snapshots")
		var checkpoints []checkpointDeleteEvidence
		if paired {
			// Snapshot deletion is separate from the workload decision.
			var ok bool
			if checkpoints, ok = p.pairedOwnerReceipts(ws, owners); !ok {
				return
			}
		}
		p.inventoryAttribution(ws, id, *q, paired, checkpoints)
		return
	}
	if len(readerOnly) > 0 {
		// With a request, the reader would decide these (above).
		for _, c := range readerOnly {
			p.refuse(ws+"/"+c, ReasonInventoryRequired, "")
		}
		return
	}
	var lane, provenance *Object
	for _, c := range rootChildren {
		switch {
		case c == "qualification" && p.cp.Enrollment == EnrollmentNeverEnrolled:
			if lane = p.initialQualificationLane(ws); lane == nil {
				return
			}
		case c == "qualification":
			if lane = p.drainVerifiedChild(ws, c); lane == nil {
				return
			}
		case c == "qualification-provenance":
			if provenance = p.drainVerifiedChild(ws, c); provenance == nil {
				return
			}
		}
	}
	retained := Retained{Object: ws, Reason: "runtime workspace retained until the data-retention decision (Q1)"}
	obj := Object{Path: ws, Class: ClassRuntime, Evidence: "drain verifier passed; every path in a family the inventory reader accepts; no owners", State: "present", Disposition: DispositionRetain, Identity: id}
	if len(owners) > 0 || provenance != nil || lane != nil && lane.Attribution != "" {
		deleted, loss, ok := p.ownersRetained(ws, owners)
		if !ok {
			return
		}
		detail := ""
		if lane != nil {
			detail += "; qualification lane present"
		}
		if provenance != nil {
			detail += "; qualification provenance present"
		}
		obj.Attribution = AttributionDrainVerifiedRetained
		obj.Evidence = fmt.Sprintf("drain verifier passed; every path in a family the inventory reader accepts; retained in place without an inventory request: owners %d (completed deletes %d, loss accepted %d)%s; tree sha256 %s", len(owners), deleted, loss, detail, tree)
		retained.Reason += "; drain-verified attribution, never purged on it (T6 needs a reader graph or a CP statement)"
	}
	p.objects[ws] = obj
	for _, child := range []*Object{lane, provenance} {
		if child != nil {
			p.objects[child.Path] = *child
		}
	}
	p.retained = append(p.retained, retained)
}

// inventoryAttribution is the reader path: an operator-supplied, pinned
// inventory request, read whenever the workspace has owners or a root child
// only the reader's content checks attribute. It is the stronger form of the
// drain-verified rule and is kept for operators who supply one.
func (p *planner) inventoryAttribution(ws string, id *Identity, q hostruntime.RecoveryInventoryRequest, paired bool, checkpoints []checkpointDeleteEvidence) {
	if p.env.Inventory == nil {
		p.refuse(ws, ReasonInventoryRequired, "")
		return
	}
	if q.FleetProfile.Workspace != ws || paired && (p.cp.Enrollment != EnrollmentEnrolled || q.NodeID == "" || q.NodeID != p.cp.NodeID) {
		p.refuse(ws, ReasonInventoryRequestMismatch, "")
		return
	}
	var graph hostruntime.RecoveryGraph
	var err error
	if paired && p.env.heldData != nil {
		graph, err = hostruntime.InspectTeardownInventoryLocked(p.ctx, q, p.env.heldData)
	} else {
		graph, err = p.env.Inventory(p.ctx, q)
	}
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
	if graphSHA == "" || !sha256Text(p.env.InventoryRequestSHA256) || !checkpointDeletesMatch(checkpoints, graph) {
		p.refuse(ws, ReasonInventoryRefused, "")
		return
	}
	bindings, _, _ := hostruntime.RebootNodeHeldBindings(graph)
	if paired != (len(bindings) > 0) || paired && !p.deletedSnapshotsMatch(ws, id, q, graph, bindings) {
		p.refuse(ws+"/paired-snapshots", ReasonInventoryRefused, "")
		return
	}
	evidence := "drain verifier passed; inventory reader accepted the root: request sha256 " + p.env.InventoryRequestSHA256 + ", graph sha256 " + graphSHA
	p.objects[ws] = Object{Path: ws, Class: ClassRuntime, Evidence: evidence, State: "present", Disposition: DispositionRetain, Identity: id}
	p.retained = append(p.retained, Retained{Object: ws, Reason: "runtime workspace retained until the data-retention decision (Q1)"})
}

// Match the complete inventory to an independent read of the deleted
// journal under the same workspace identity. This never grants purge.
func (p *planner) deletedSnapshotsMatch(ws string, id *Identity, q hostruntime.RecoveryInventoryRequest, graph hostruntime.RecoveryGraph, bindings map[string]hostruntime.RecoverySnapshotBinding) bool {
	return p.deletedSnapshotHistory(ws, id, q, graph, bindings) != nil
}

func (p *planner) deletedSnapshotHistory(ws string, id *Identity, q hostruntime.RecoveryInventoryRequest, graph hostruntime.RecoveryGraph, bindings map[string]hostruntime.RecoverySnapshotBinding) []hostruntime.DeletedSnapshotEvidence {
	fd, err := p.fs.openDir(ws)
	if err != nil {
		return nil
	}
	root := os.NewFile(uintptr(fd), ws)
	defer root.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Dev != id.Device || st.Ino != id.Inode {
		return nil
	}
	history, err := hostruntime.VerifyDeletedSnapshotHistoryAt(p.ctx, root)
	if err != nil || len(history) == 0 || len(history) != len(bindings) {
		return nil
	}
	if !snapshotAttributionMatches(q, graph, bindings, history) {
		return nil
	}
	return history
}

// Node-held graph records have no owner. Bind them explicitly to the
// independent project and machine claims, fleet routes and boot artifacts.
func snapshotAttributionMatches(q hostruntime.RecoveryInventoryRequest, graph hostruntime.RecoveryGraph, bindings map[string]hostruntime.RecoverySnapshotBinding, history []hostruntime.DeletedSnapshotEvidence) bool {
	owners := make(map[string]hostruntime.RecoveryOwnerProfile, len(graph.Owners))
	for _, owner := range graph.Owners {
		owners[owner.OwnerOperationID] = owner
	}
	routes := map[string]*hostruntime.RecoveryFleetRoute{}
	journal := map[string]hostruntime.RecoveryGraphNode{}
	for _, n := range graph.Nodes {
		if n.Snapshot != nil {
			journal[n.Path] = n
		}
		if n.Route != nil {
			routes[n.Route.OperationID] = n.Route
		}
	}
	profile := q.FleetProfile
	initrd := ""
	if profile.Initrd != nil {
		initrd = profile.Initrd.SHA256
	}
	generation := q.OldGeneration.SHA256()
	for _, item := range history {
		// The graph is returned in the descriptor's device coordinates.
		// The independent live pin must agree, even after device renumbering.
		for _, record := range item.Records {
			n, ok := journal[record.Path]
			if !ok || n.Identity.Device != q.Root.AllowedParent.Identity.Device || record.Identity != n.Identity || record.SHA256 != n.ContentSHA256 {
				return false
			}
			delete(journal, record.Path)
		}
		c, b := item.Capture, item.Binding
		owner, ok := owners[c.DiskOwnerOperationID]
		route := routes[c.SourceStartOperationID]
		if !ok || owner.MachineID != b.SourceMachineID || owner.ProjectID != b.ProjectID ||
			route == nil || route.Owner != owner.OwnerOperationID || route.CommandSHA256 != c.SourceStartCommandSHA256 ||
			c.SourceNodeID != q.NodeID || c.SourceNodeGenerationSHA256 != generation || c.QualifiedProfileSHA256 != q.OldGeneration.ProfileSHA256 ||
			c.KernelSHA256 != profile.Kernel.SHA256 || c.InitrdSHA256 != initrd || c.RootFSSHA256 != profile.RootFS.SHA256 || c.DataDiskSHA256 != profile.DataDisk.SHA256 ||
			routes[c.OperationID] != nil || routes[item.Delete.OperationID] != nil ||
			b.State != hostruntime.RecoverySnapshotDeleted || bindings[b.SnapshotID] != b {
			return false
		}
	}
	return len(journal) == 0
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
// this rule: its lane is attributed by drainVerifiedChild instead.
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
// accept. It returns the owner directories, the root children and the tree
// digest: the SHA-256 of every entry's path, type, mode, owner, size, inode
// and change times, in walk order. The drain-verified attribution binds it,
// so apply's rebuild refuses any change after review (plan_changed).
func (p *planner) workspaceFamilies(ws string) ([]string, []string, string, bool) {
	fd, err := p.fs.openDir(ws)
	if err != nil {
		p.refuse(ws, ReasonUnsafeAncestor, "")
		return nil, nil, "", false
	}
	defer unix.Close(fd)
	var rootStat unix.Stat_t
	if unix.Fstat(fd, &rootStat) != nil {
		p.refuse(ws, ReasonWorkspaceBound, "")
		return nil, nil, "", false
	}
	tree := sha256.New()
	entry := func(rel string, st unix.Stat_t) {
		fmt.Fprintf(tree, "%q %o %d %d %d %d %d.%d %d.%d\n", rel, st.Mode, st.Uid, st.Gid, st.Size, st.Ino, st.Mtim.Sec, st.Mtim.Nsec, st.Ctim.Sec, st.Ctim.Nsec)
	}
	entry("", rootStat)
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
			entry(child, st)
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
	return owners, rootChildren, hex.EncodeToString(tree.Sum(nil)), ok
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

// deletionRecordLimit is the delete writer's journal bound.
const deletionRecordLimit = 65536

// drainVerifiedChild attributes an enrolled node's qualification lane
// (WORKSPACE/qualification) or its provenance captures
// (WORKSPACE/qualification-provenance) without an inventory request. The
// drain verifier has passed: the lane's runs/ is empty and every operation
// intent has a cleanup-verified receipt. On top of it the directory must
// have exactly the shape its writer leaves, read below the pinned workspace
// by descriptor:
//
//   - the directory itself: on the workspace device, mode 0700, owner root,
//     group root or the service group (the helper unit runs User=root,
//     Group=61002);
//   - the lane holds only operations/ and runs/, each of that same shape;
//     runs/ is empty and operations/ holds regular files only;
//   - the provenance directory holds regular files only;
//   - every file: a regular file with one link, owner root, no group or
//     other permission bits.
//
// Any other shape is unattributed with retained_object_shape. The
// directory's identity is bound into the plan. The tree digest binds the
// rest. It is retained (Q1) and never purged on this attribution.
func (p *planner) drainVerifiedChild(ws, name string) *Object {
	dir := ws + "/" + name
	o, err := p.fs.lookup(dir)
	if err != nil {
		p.refuse(dir, ReasonRetainedShape, "")
		return nil
	}
	defer o.close()
	var wsStat unix.Stat_t
	if unix.Fstat(o.parent, &wsStat) != nil {
		p.refuse(dir, ReasonRetainedShape, "")
		return nil
	}
	dirOK := func(st unix.Stat_t) bool {
		return st.Mode&unix.S_IFMT == unix.S_IFDIR && st.Dev == wsStat.Dev && st.Mode&07777 == 0700 && st.Uid == p.env.RootUID && (st.Gid == p.env.RootGID || st.Gid == p.env.ServiceGID)
	}
	fileOK := func(st unix.Stat_t) bool {
		return st.Mode&unix.S_IFMT == unix.S_IFREG && st.Nlink == 1 && st.Uid == p.env.RootUID && st.Mode&0077 == 0
	}
	if !dirOK(o.st) {
		p.refuse(dir, ReasonRetainedShape, kindOf(o.st.Mode))
		return nil
	}
	// files checks that every entry of the opened directory fd is a file of
	// the accepted shape and returns how many there are.
	files := func(fd int, rel string) (int, bool) {
		names, err := dirNames(fd, maxTreeEntries)
		if err != nil {
			p.refuse(rel, ReasonRetainedShape, "")
			return 0, false
		}
		for _, n := range names {
			var st unix.Stat_t
			if unix.Fstatat(fd, n, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || !fileOK(st) {
				p.refuse(rel+"/"+n, ReasonRetainedShape, kindOf(st.Mode))
				return 0, false
			}
		}
		return len(names), true
	}
	if name == "qualification-provenance" {
		if _, ok := files(o.fd, dir); !ok {
			return nil
		}
	} else {
		names, err := o.names(maxTreeEntries)
		if err != nil {
			p.refuse(dir, ReasonRetainedShape, "")
			return nil
		}
		for _, n := range names {
			sub := dir + "/" + n
			var st unix.Stat_t
			if (n != "operations" && n != "runs") || unix.Fstatat(o.fd, n, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || !dirOK(st) {
				p.refuse(sub, ReasonRetainedShape, kindOf(st.Mode))
				return nil
			}
			fd, err := unix.Openat(o.fd, n, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if err != nil {
				p.refuse(sub, ReasonRetainedShape, "directory")
				return nil
			}
			var now unix.Stat_t
			count, ok := 0, unix.Fstat(fd, &now) == nil && now.Dev == st.Dev && now.Ino == st.Ino
			if ok {
				count, ok = files(fd, sub)
			} else {
				p.refuse(sub, ReasonRetainedShape, "directory")
			}
			unix.Close(fd)
			if !ok {
				return nil
			}
			if n == "runs" && count != 0 {
				p.refuse(sub, ReasonRetainedShape, "directory")
				return nil
			}
		}
	}
	evidence := "enrolled node: qualification lane (operations and runs only, runs empty) retained in place; drain verifier passed; retained with the workspace (Q1)"
	if name == "qualification-provenance" {
		evidence = "enrolled node: qualification provenance captures retained in place; drain verifier passed; retained with the workspace (Q1)"
	}
	return &Object{Path: dir, Class: ClassRuntime, Attribution: AttributionDrainVerifiedRetained, Evidence: evidence, State: "present", Disposition: DispositionRetain, Identity: identityOf(o.st)}
}

// ownersRetained checks every owner directory under fleet/ against the
// decision record's attestation. Without inventory an enrolled node can
// also retain a verified, checkpoint-deleted warm owner. Any other owner
// without a completed ordinary delete is accepted only when the
// record says loss_accepted; otherwise (typed_teardown_completed, or no
// decision bound) it is unattributed with owner_not_deleted.
func (p *planner) ownersRetained(ws string, owners []string) (deleted, loss int, ok bool) {
	ok = true
	for _, owner := range owners {
		switch {
		case operationName.MatchString(owner) && (p.completedDelete(ws, owner) || p.retainedCheckpointDelete(ws, owner)):
			deleted++
		case p.workload == WorkloadTeardownAcceptedLoss:
			loss++
		default:
			p.refuse(ws+"/fleet/"+owner, ReasonOwnerNotDeleted, "")
			ok = false
		}
	}
	return deleted, loss, ok
}

// completedDelete reports whether the owner directory fleet/OWNER holds the
// local evidence of a completed machine delete, the closed state
// PersistentManager.deleteLocked leaves (the reader's deleted-owner
// closure, reboot_inventory_deletions_linux.go):
//
//  1. persistent-deletions/ is a directory, owner root, mode 0700, group
//     root or the owner directory's group, holding exactly H.intent.json
//     and H.receipt.json for one operation H;
//  2. both are regular files with one link, owner root, mode 0600, at most
//     64 KiB, byte-equal, the canonical encoding of a valid DeleteReceipt
//     whose original operation is H (runtime stopped, disks removed);
//  3. H is the owner itself, or the owner has a restart lineage (the drain
//     verifier's VerifyDeletedRestartHistory binds a restarted head);
//  4. persistent/H.stopped.json is a cleanup-verified stopped observation of
//     H with the receipt's command and profile, stopped no later than the
//     delete;
//  5. H's fleet route (fleet/H.json, or its retired copy under the owner)
//     names this owner, H and the receipt's command;
//  6. no persistent-disks entry remains, and there is no ordinary resume
//     cleanup beside the delete.
//
// Every read is below the pinned workspace by descriptor. A stale or forged
// record can only make the plan retain the workspace: nothing in it is
// moved, archived or deleted, and no control-plane authority follows from
// the plan or the receipt (CKP-104 B).
func (p *planner) completedDelete(ws, owner string) bool {
	base := ws + "/fleet/" + owner
	ownerObs, err := p.fs.lookup(base)
	if err != nil {
		return false
	}
	ownerGID := ownerObs.st.Gid
	ownerObs.close()
	dir := base + "/persistent-deletions"
	o, err := p.fs.lookup(dir)
	if err != nil {
		return false
	}
	st := o.st
	names, err := o.names(3)
	o.close()
	if err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != p.env.RootUID || st.Mode&07777 != 0700 || (st.Gid != p.env.RootGID && st.Gid != ownerGID) || len(names) != 2 {
		return false
	}
	head := strings.TrimSuffix(names[0], ".intent.json")
	if !operationName.MatchString(head) || names[0] != head+".intent.json" || names[1] != head+".receipt.json" {
		return false
	}
	intent, ok := p.rootRecord(dir+"/"+names[0], deletionRecordLimit, 0600)
	if !ok {
		return false
	}
	raw, ok := p.rootRecord(dir+"/"+names[1], deletionRecordLimit, 0600)
	if !ok || !bytes.Equal(intent, raw) {
		return false
	}
	var receipt hostruntime.DeleteReceipt
	if json.Unmarshal(raw, &receipt) != nil {
		return false
	}
	if canonical, err := json.Marshal(receipt); err != nil || !bytes.Equal(canonical, raw) || !receipt.Valid() || receipt.OriginalOperationID != head {
		return false
	}
	if head != owner {
		if l, err := p.fs.lookup(base + "/persistent-lineage"); err != nil {
			return false
		} else if l.st.Mode&unix.S_IFMT != unix.S_IFDIR {
			l.close()
			return false
		} else {
			l.close()
		}
	}
	b, ok := p.rootRecord(base+"/persistent/"+head+".stopped.json", 1<<20, 0)
	if !ok {
		return false
	}
	var stopped hostruntime.PersistentStatus
	if json.Unmarshal(b, &stopped) != nil || !stopped.ValidObservation() || stopped.State != "stopped" || !stopped.Evidence.CleanupVerified || stopped.OperationID != head ||
		stopped.CommandSHA256 != receipt.CommandSHA256 || stopped.ProfileSHA256 != receipt.ProfileSHA256 || stopped.StoppedAt == nil || receipt.DeletedAt.Before(*stopped.StoppedAt) {
		return false
	}
	routes := 0
	for _, route := range []string{ws + "/fleet/" + head + ".json", base + "/" + hostruntime.FleetRetiredRouteFamily + "/" + head + ".json"} {
		b, ok := p.rootRecord(route, 1<<20, 0)
		if !ok {
			if _, err := p.fs.stat(route); errors.Is(err, errAbsent) {
				continue
			}
			return false
		}
		var r struct {
			Owner         string `json:"owner"`
			OperationID   string `json:"operation_id"`
			CommandSHA256 string `json:"command_sha256"`
		}
		if json.Unmarshal(b, &r) != nil || r.Owner != owner || r.OperationID != head || r.CommandSHA256 != receipt.CommandSHA256 {
			return false
		}
		routes++
	}
	if routes == 0 {
		return false
	}
	if d, err := p.fs.lookup(base + "/persistent-disks"); err == nil {
		left, err := d.names(1)
		isDir := d.st.Mode&unix.S_IFMT == unix.S_IFDIR
		d.close()
		if err != nil || !isDir || len(left) != 0 {
			return false
		}
	} else if !errors.Is(err, errAbsent) {
		return false
	}
	if _, err := p.fs.stat(base + "/ordinary-resume-cleanups"); !errors.Is(err, errAbsent) {
		return false
	}
	return true
}

// rootRecord reads a root-owned, single-link regular file that is not group
// or world writable, below the pinned root by descriptor. mode, when not
// zero, is the exact permission the writer uses.
func (p *planner) rootRecord(path string, limit int64, mode uint32) ([]byte, bool) {
	o, err := p.fs.lookup(path)
	if err != nil {
		return nil, false
	}
	defer o.close()
	st := o.st
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != p.env.RootUID || st.Nlink != 1 || st.Mode&0022 != 0 || (mode != 0 && st.Mode&07777 != mode) {
		return nil, false
	}
	b, err := o.readAll(limit)
	return b, err == nil
}
