//go:build linux

package hostruntime

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

type rebootCollectionHook func(string)

func (h rebootCollectionHook) reached(stage string) {
	if h != nil {
		h(stage)
	}
}

// Durable boundaries, in order. Production passes no hook. Tests can also
// observe partial quarantine reads before publication or during replay.
//
//	registry_created            cleaned owner only: root registry entry created
//	root:<writer stage>         cleaned owner only: root fence published
//	intent:<writer stage>       collection intent (exact plan) published
//	quarantine_created          per-operation quarantine directory fsynced
//	renamed:<quarantine name>   one top-level owner directory or route moved
//	renames_synced              fleet, quarantine and root directories fsynced
//	quarantined:<writer stage>  full quarantine tree proven equal to the plan
//	deleted:<relative path>     one planned object unlinked
//	quarantine_removed          quarantine directory removed and root fsynced
//	result:<writer stage>       deletion receipt published
func collectRegisteredRoot(ctx context.Context, p RebootRecoveryPolicy, in RebootCollectionExecution, observe func(context.Context) (GenerationObservation, error), procRoot string, hook func(string)) (RebootCollectionResult, error) {
	var empty RebootCollectionResult
	// Step 2 gate (design §7): no version 3 collection before any observation,
	// lock or journal.
	if e := RebootCollectionV3Refusal(in.Command, in.Graph); e != nil {
		return empty, e
	}
	if ctx == nil || observe == nil || os.Geteuid() != 0 || !in.Valid() || procRoot == "" {
		return empty, ErrInvalid
	}
	c, g := in.Command, in.Graph
	reached := rebootCollectionHook(hook).reached
	authorize := func() (GenerationObservation, error) {
		if e := ctx.Err(); e != nil {
			return GenerationObservation{}, e
		}
		current, e := observe(ctx)
		if e != nil {
			return current, e
		}
		return current, p.authorizeCollection(in, current, time.Now().UTC())
	}
	if _, e := authorize(); e != nil {
		return empty, e
	}
	statefd, e := openOwnershipPath(p.StateDirectory, unix.O_RDONLY|unix.O_DIRECTORY)
	if e != nil {
		return empty, e
	}
	state := os.NewFile(uintptr(statefd), p.StateDirectory)
	defer state.Close()
	stateIdentity, st, e := ownershipObjectFD(statefd)
	if e != nil || stateIdentity != p.StateDirectoryIdentity || st.Uid != 0 || st.Gid != uint32(os.Getegid()) || st.Mode&07777 != 0700 {
		return empty, ErrRecoveryRequired
	}
	// The same exclusive registry lock serializes retirement, preparation and
	// collection on this helper: no other recovery operation is in flight.
	if unix.Flock(statefd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return empty, ErrBusy
	}
	rootPath := c.Registration.Root.Components[len(c.Registration.Root.Components)-1].Path
	key := rebootRootKey(rootPath)
	// A version 1 collection never creates the registry entry: a completed
	// retirement fence for this exact root must already exist. A cleaned
	// owner is never retired, so its collection may be the first recovery
	// mutation of the root: it then creates the same root fence retirement
	// would, under the pinned inventory and before its intent, which blocks
	// ordinary admission on the root exactly as a retirement does.
	dirfd := -1
	defer func() {
		if dirfd >= 0 {
			unix.Close(dirfd)
		}
	}()
	var dirIdentity ObjectIdentity
	var dirMetadata unix.Stat_t
	openRegistry := func() error {
		fd, e := unix.Openat(statefd, key, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if e != nil {
			return e
		}
		identity, metadata, e := ownershipObjectFD(fd)
		if e != nil || metadata.Uid != 0 || metadata.Gid != uint32(os.Getegid()) || metadata.Mode&07777 != 0700 {
			unix.Close(fd)
			return ErrRecoveryRequired
		}
		dirfd, dirIdentity, dirMetadata = fd, identity, metadata
		return nil
	}
	registered, publishRoot := true, false
	if e = openRegistry(); e != nil {
		if c.Version != 2 || !errors.Is(e, unix.ENOENT) {
			return empty, ErrRecoveryRequired
		}
		registered = false
	}
	checkNamed := func() error {
		fd, e := openOwnershipPath(p.StateDirectory, unix.O_RDONLY|unix.O_DIRECTORY)
		if e != nil {
			return ErrRecoveryRequired
		}
		actual, current, e := ownershipObjectFD(fd)
		unix.Close(fd)
		if e != nil || actual != stateIdentity || current.Uid != st.Uid || current.Gid != st.Gid || current.Mode != st.Mode {
			return ErrRecoveryRequired
		}
		var named unix.Stat_t
		if unix.Fstatat(statefd, key, &named, unix.AT_SYMLINK_NOFOLLOW) != nil || named.Mode&unix.S_IFMT != unix.S_IFDIR || named.Dev != dirIdentity.Device || named.Ino != dirIdentity.Inode || named.Mode != dirMetadata.Mode {
			return ErrRecoveryRequired
		}
		return nil
	}
	write := func(name string, value any, stage string) error {
		if _, e := authorize(); e != nil {
			return e
		}
		if e := checkNamed(); e != nil {
			return e
		}
		if e := writeRebootJournalWithHook(dirfd, name, value, func(_, point string) { reached(stage + ":" + point) }); e != nil {
			return e
		}
		return checkNamed()
	}
	rootFence := rebootRootFence{1, p.NodeID, c.Registration.Root}
	if registered {
		// The registry entry may have been created by a run that died, or
		// whose fsync failed, right after mkdir. Its name must be durable
		// before any fence, intent or result in it counts and before the
		// collection removes anything on their strength.
		if e = durableSyncDir(statefd, "reboot-root"); e != nil {
			return empty, e
		}
		var fence rebootRootFence
		if e = readRebootJournal(dirfd, "root.json", &fence); os.IsNotExist(e) && c.Version == 2 {
			// A crash after this collection created the registry entry may
			// precede root publication. Recover only an empty pinned entry,
			// never unidentified contents, as retirement does.
			names, e := rebootCollectionNames(dirfd, 1)
			if e != nil || len(names) != 0 {
				return empty, ErrRecoveryRequired
			}
			publishRoot = true
		} else if e != nil {
			return empty, ErrRecoveryRequired
		} else {
			a, _ := json.Marshal(fence)
			b, _ := json.Marshal(rootFence)
			if string(a) != string(b) {
				return empty, ErrRecoveryRequired
			}
			if e = rebootCollectionJournalInventory(dirfd, c); e != nil {
				return empty, e
			}
		}
	}
	var proof error
	if c.Version == 2 {
		// A cleaned or deleted owner was never retired: its authority is
		// the accepted cleanup or the completed deletion, which the fresh
		// inventory below binds record by record.
		// Without a published registry entry no retirement journal exists.
		if registered && !publishRoot {
			proof = rebootCollectionCleanedProof(dirfd, c)
		}
	} else {
		proof = rebootCollectionRetirementProof(dirfd, p, c)
	}
	if proof != nil {
		return empty, proof
	}
	// publish creates (when absent) and publishes the root fence. It runs only
	// inside the pinned inventory, after the observed graph equals the command
	// graph, and before the collection intent.
	publish := func() error {
		if !registered {
			if e := durableNamespace("mkdir", "reboot-root", func() error {
				if err := checkCollectionMutation(ctx, in.Grant.Payload.ExpiresAt); err != nil {
					return err
				}
				return unix.Mkdirat(statefd, key, 0700)
			}); e != nil {
				return ErrRecoveryRequired
			}
			if e := durableSyncDir(statefd, "reboot-root"); e != nil {
				return e
			}
			if e := openRegistry(); e != nil {
				return ErrRecoveryRequired
			}
			registered, publishRoot = true, true
			reached("registry_created")
		}
		if publishRoot {
			if e := write("root.json", rootFence, "root"); e != nil {
				return e
			}
			publishRoot = false
		}
		return nil
	}

	intentName, quarantinedName, resultName := c.OperationID+".collect-intent.json", c.OperationID+".collect-quarantined.json", c.OperationID+".collect-result.json"
	var intent rebootCollectionIntent
	var marker rebootCollectionQuarantined
	var result RebootCollectionResult
	haveIntent, haveMarker, haveResult, err := false, false, false, error(nil)
	if registered && !publishRoot {
		if haveIntent, err = readOptionalRebootJournal(dirfd, intentName, &intent); err != nil {
			return empty, err
		}
		if haveMarker, err = readOptionalRebootJournal(dirfd, quarantinedName, &marker); err != nil {
			return empty, err
		}
		if haveResult, err = readOptionalRebootJournal(dirfd, resultName, &result); err != nil {
			return empty, err
		}
	}
	if (haveMarker && !haveIntent) || (haveResult && !haveMarker) {
		return empty, ErrRecoveryRequired
	}
	if haveIntent && !rebootCollectionIntentMatches(intent, c, g) {
		return empty, ErrRecoveryRequired
	}
	if haveMarker && (marker.Version != 1 || marker.IntentSHA256 != rebootHash("collection-intent", intent) || !marker.Quarantine.Valid()) {
		return empty, ErrRecoveryRequired
	}
	if haveResult {
		// A published receipt is historical fact; replay returns it unchanged.
		if !result.ValidFor(c, g) || result.IntentSHA256 != marker.IntentSHA256 || result.QuarantineIdentity != marker.Quarantine {
			return empty, ErrRecoveryRequired
		}
		return result, nil
	}
	uids := map[uint32]bool{}
	for _, owner := range g.Owners {
		for _, selected := range c.SelectedOwnerIDs {
			if owner.OwnerOperationID == selected {
				uids[owner.RuntimeUID] = true
			}
		}
	}
	if !haveIntent {
		_, e = inspectRecoveryInventoryPinned(ctx, recoveryInventoryForCollection(c, g), func(observed RecoveryGraph, revalidate func() error) error {
			if observed.SHA256() != g.SHA256() {
				return ErrRecoveryRequired
			}
			rootfd, e := openRebootRegisteredRoot(c.Registration)
			if e != nil {
				return e
			}
			defer unix.Close(rootfd)
			if e = rebootCollectionQuarantineAbsent(rootfd, c.OperationID); e != nil {
				return e
			}
			resources, e := planRebootCollection(ctx, rootfd, c, g)
			if e != nil {
				return e
			}
			live, e := collectionLiveResources(rootfd, resources)
			if e != nil {
				return e
			}
			if e = rebootCollectionRuntimeAbsent(ctx, procRoot, live, uids); e != nil {
				return e
			}
			// The inventory hashed every file under these locks; revalidation
			// proves no file or directory metadata changed since that hash.
			if e = revalidate(); e != nil {
				return e
			}
			intent = rebootCollectionIntentFor(c, g, resources)
			if !rebootCollectionIntentMatches(intent, c, g) {
				return ErrRecoveryRequired
			}
			if e = publish(); e != nil {
				return e
			}
			return write(intentName, intent, "intent")
		})
		if e != nil {
			return empty, e
		}
	}
	return advanceRebootCollection(ctx, in, intent, haveMarker, marker, uids, procRoot, authorize, write, quarantinedName, resultName, hook)
}

func readOptionalRebootJournal(dirfd int, name string, out any) (bool, error) {
	e := readRebootJournal(dirfd, name, out)
	if os.IsNotExist(e) {
		return false, nil
	}
	if e != nil {
		return false, ErrRecoveryRequired
	}
	return true, nil
}

func rebootCollectionIntentMatches(intent rebootCollectionIntent, c RebootCollectionCommand, g RecoveryGraph) bool {
	if !validCollectionResources(c, g, intent.Resources) {
		return false
	}
	a, _ := json.Marshal(intent)
	b, _ := json.Marshal(rebootCollectionIntentFor(c, g, intent.Resources))
	return string(a) == string(b)
}

// rebootCollectionJournalInventory refuses unknown registry contents and a
// second collection of the same machine under another operation.
func rebootCollectionJournalInventory(dirfd int, c RebootCollectionCommand) error {
	duplicate, e := unix.Openat(dirfd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(duplicate), "collection registry")
	entries, e := f.ReadDir(2050)
	f.Close()
	if e != nil && e != io.EOF {
		return e
	}
	if len(entries) > 2049 {
		return ErrRecoveryRequired
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() {
			return ErrRecoveryRequired
		}
		if name == "root.json" {
			continue
		}
		id := strings.TrimSuffix(strings.TrimSuffix(name, ".intent.json"), ".result.json")
		if rebootCollectionJournalName(name) {
			if strings.HasSuffix(name, ".collect-intent.json") && !strings.HasPrefix(name, c.OperationID+".") {
				var other rebootCollectionIntent
				if readRebootJournal(dirfd, name, &other) != nil || other.Command.OperationID+".collect-intent.json" != name {
					return ErrRecoveryRequired
				}
				if other.Command.MachineID == c.MachineID || (other.Command.RetirementOperationID != "" && other.Command.RetirementOperationID == c.RetirementOperationID) {
					return ErrRecoveryRequired
				}
				if other.Command.CleanedOwner != nil && c.CleanedOwner != nil && (other.Command.CleanedOwner.OwnerOperationID == c.CleanedOwner.OwnerOperationID || other.Command.CleanedOwner.CleanupOperationID == c.CleanedOwner.CleanupOperationID) {
					return ErrRecoveryRequired
				}
				// A second deleted-owner collection of the same owner or the
				// same completed deletion (CKP-06 D1).
				if other.Command.DeletedOwner != nil && c.DeletedOwner != nil && (other.Command.DeletedOwner.OwnerOperationID == c.DeletedOwner.OwnerOperationID || other.Command.DeletedOwner.DeleteOperationID == c.DeletedOwner.DeleteOperationID) {
					return ErrRecoveryRequired
				}
				// A second checkpoint-deleted collection of the same owner
				// or the same completed checkpoint delete (CKP-102 CD2).
				if other.Command.CheckpointDeletedOwner != nil && c.CheckpointDeletedOwner != nil && (other.Command.CheckpointDeletedOwner.OwnerOperationID == c.CheckpointDeletedOwner.OwnerOperationID || other.Command.CheckpointDeletedOwner.CleanupOperationID == c.CheckpointDeletedOwner.CleanupOperationID) {
					return ErrRecoveryRequired
				}
			}
			continue
		}
		if !operationPattern.MatchString(id) || (name != id+".intent.json" && name != id+".result.json") {
			return ErrRecoveryRequired
		}
	}
	return nil
}

// rebootCollectionRetirementProof requires this helper's own durable
// retirement intent and receipt for exactly the command's retirement.
func rebootCollectionRetirementProof(dirfd int, p RebootRecoveryPolicy, c RebootCollectionCommand) error {
	var intent rebootRetirementIntent
	var result RebootRetirementResult
	if readRebootJournal(dirfd, c.RetirementOperationID+".intent.json", &intent) != nil || readRebootJournal(dirfd, c.RetirementOperationID+".result.json", &result) != nil {
		return ErrRecoveryRequired
	}
	if intent.Version != 1 || intent.Command.OperationID != c.RetirementOperationID || intent.CommandSHA256 != RebootRetirementCommandSHA256(intent.Command) || intent.Command.Registration.NodeID != p.NodeID || result.RetirementJournalSHA256 != rebootHash("retirement-intent", intent) || !c.MatchesRetirement(intent.Command, result) {
		return ErrRecoveryRequired
	}
	return nil
}

// rebootCollectionCleanedProof requires that this helper never retired the
// cleaned or deleted machine: no retirement journal in the registry names it.
// Its collection authority is the control plane's accepted cleanup or
// completed deletion, bound by the command to the exact receipt the fresh
// inventory validates.
func rebootCollectionCleanedProof(dirfd int, c RebootCollectionCommand) error {
	var owner string
	switch {
	case c.Version == 2 && c.CleanedOwner != nil && c.DeletedOwner == nil && c.CheckpointDeletedOwner == nil:
		owner = c.CleanedOwner.OwnerOperationID
	case c.Version == 2 && c.DeletedOwner != nil && c.CleanedOwner == nil && c.CheckpointDeletedOwner == nil:
		owner = c.DeletedOwner.OwnerOperationID
	case c.Version == 2 && c.CheckpointDeletedOwner != nil && c.CleanedOwner == nil && c.DeletedOwner == nil:
		owner = c.CheckpointDeletedOwner.OwnerOperationID
	default:
		return ErrRecoveryRequired
	}
	names, e := rebootCollectionNames(dirfd, 2049)
	if e != nil {
		return e
	}
	for _, name := range names {
		id, ok := strings.CutSuffix(name, ".intent.json")
		if !ok || rebootCollectionJournalName(name) || !operationPattern.MatchString(id) {
			continue
		}
		var intent rebootRetirementIntent
		if readRebootJournal(dirfd, name, &intent) != nil {
			return ErrRecoveryRequired
		}
		if intent.Command.MachineID == c.MachineID {
			return ErrRecoveryRequired
		}
		for _, selected := range intent.Command.SelectedOwnerIDs {
			if selected == owner {
				return ErrRecoveryRequired
			}
		}
	}
	return nil
}

func recoveryInventoryForCollection(c RebootCollectionCommand, g RecoveryGraph) RecoveryInventoryRequest {
	claims := make([]RecoveryOwnerClaim, len(g.Owners))
	for i, o := range g.Owners {
		claims[i] = RecoveryOwnerClaim{o.OwnerOperationID, o.ProjectID, o.MachineID}
	}
	return RecoveryInventoryRequest{registrationGeneration: &c.Registration.CurrentGeneration, Version: c.Registration.Version, GenerationWorkspaceRole: c.Registration.GenerationWorkspaceRole, NodeID: c.Registration.NodeID, Root: c.Registration.Root, FleetProfile: g.FleetProfile, FleetLimits: g.FleetLimits, OldGeneration: c.Registration.OldGeneration, Owners: claims}
}

// openRebootRegisteredRoot opens every registered ancestor without following
// symlinks and requires its exact identity and protection.
func openRebootRegisteredRoot(reg RecoveryRootRegistration) (int, error) {
	root := reg.Root
	var device uint64
	g := reg.CurrentGeneration
	if g.WorkspaceFilesystemUUID == "" {
		g.WorkspaceDevice = root.AllowedParent.Identity.Device
	}
	components := append([]RecoveryRootComponent{root.AllowedParent}, root.Components...)
	last := -1
	for _, component := range components {
		fd, e := openOwnershipPath(component.Path, unix.O_RDONLY|unix.O_DIRECTORY)
		if e != nil {
			if last >= 0 {
				unix.Close(last)
			}
			return -1, ErrRecoveryRequired
		}
		identity, st, e := ownershipObjectFD(fd)
		if last >= 0 {
			unix.Close(last)
		}
		last = fd
		if device == 0 {
			device = identity.Device
		}
		if e != nil || identity.Inode != component.Identity.Inode || identity.Device != device || !workspaceMatchesFD(fd, g, device) || st.Uid != component.UID || st.Gid != component.GID || st.Mode&07777 != component.Mode {
			unix.Close(fd)
			return -1, ErrRecoveryRequired
		}
	}
	var fs unix.Statfs_t
	if unix.Fstatfs(last, &fs) != nil || int64(fs.Type) != root.FilesystemType {
		unix.Close(last)
		return -1, ErrRecoveryRequired
	}
	return last, nil
}

func openRebootCollectionDirectory(parent int, name string, want ObjectIdentity) (int, unix.Stat_t, error) {
	var named, held unix.Stat_t
	if unix.Fstatat(parent, name, &named, unix.AT_SYMLINK_NOFOLLOW) != nil || named.Mode&unix.S_IFMT != unix.S_IFDIR {
		return -1, named, ErrRecoveryRequired
	}
	fd, e := unix.Openat(parent, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return -1, named, ErrRecoveryRequired
	}
	if unix.Fstat(fd, &held) != nil || held.Dev != named.Dev || held.Ino != named.Ino || (want.Valid() && (uint64(held.Dev) != want.Device || held.Ino != want.Inode)) {
		unix.Close(fd)
		return -1, named, ErrRecoveryRequired
	}
	return fd, held, nil
}

func rebootCollectionNames(fd int, bound int) ([]string, error) {
	duplicate, e := unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(duplicate), "collection directory")
	names, e := f.Readdirnames(bound + 1)
	f.Close()
	if e != nil && e != io.EOF {
		return nil, e
	}
	if len(names) > bound {
		return nil, ErrRecoveryRequired
	}
	sort.Strings(names)
	return names, nil
}

func rebootCollectionObserved(relative string, st unix.Stat_t) (RebootCollectionResource, bool) {
	r := RebootCollectionResource{Path: relative, Identity: ObjectIdentity{Device: uint64(st.Dev), Inode: st.Ino}, UID: st.Uid, GID: st.Gid, Mode: st.Mode & 07777}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		r.Type = "directory"
	case unix.S_IFREG:
		r.Type, r.Links, r.Size, r.ModifiedUnixNano = "file", uint64(st.Nlink), st.Size, st.Mtim.Nano()
	case unix.S_IFSOCK, unix.S_IFCHR:
		r.Type, r.Links, r.ModifiedUnixNano = "special", uint64(st.Nlink), st.Mtim.Nano()
	default:
		return r, false
	}
	return r, true
}

// collectionStatMatches pins a planned object. Directory size and times change
// as children are removed; files pin size, link count and modification time;
// a hard link created anywhere raises the link count and refuses.
func collectionStatMatches(want RebootCollectionResource, st unix.Stat_t) bool {
	got, ok := rebootCollectionObserved(want.Path, st)
	if !ok || got.Type != want.Type || got.Identity != want.Identity || got.UID != want.UID || got.GID != want.GID || got.Mode != want.Mode {
		return false
	}
	if want.Type == "directory" {
		return true
	}
	return got.Links == want.Links && got.Size == want.Size && got.ModifiedUnixNano == want.ModifiedUnixNano && (want.Type != "file" || got.Links == 1)
}

// planRebootCollection walks the selected owners' directories with
// descriptor-relative opens. Every file must be a registered graph node and
// every special object a registered runtime context object; foreign files,
// symlinks, hard links and other types refuse before any durable intent.
func planRebootCollection(ctx context.Context, rootfd int, c RebootCollectionCommand, g RecoveryGraph) ([]RebootCollectionResource, error) {
	owners, ownerIDs, operations := collectionSelected(g, c.ProjectID, c.MachineID)
	objects, _, ok := expectedCollectionObjects(g, owners)
	if !ok {
		return nil, ErrRecoveryRequired
	}
	var rootStat unix.Stat_t
	if unix.Fstat(rootfd, &rootStat) != nil {
		return nil, ErrRecoveryRequired
	}
	fleet := g.FleetDirectory.Identity
	fleet.Device = rootStat.Dev
	fleetfd, _, e := openRebootCollectionDirectory(rootfd, "fleet", fleet)
	if e != nil {
		return nil, e
	}
	defer unix.Close(fleetfd)
	var out []RebootCollectionResource
	var walk func(parent int, name, relative string, want ObjectIdentity) error
	walk = func(parent int, name, relative string, want ObjectIdentity) error {
		if e := ctx.Err(); e != nil {
			return e
		}
		if len(out) >= MaxRebootCollectionResources || !rebootPath(relative, false) {
			return ErrRecoveryRequired
		}
		var st unix.Stat_t
		if unix.Fstatat(parent, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil {
			return ErrRecoveryRequired
		}
		if st.Dev != rootStat.Dev {
			return ErrRecoveryRequired
		}
		r, known := rebootCollectionObserved(relative, st)
		// The durable intent remains in the registration boot's coordinates.
		r.Identity.Device = g.FleetDirectory.Identity.Device
		if want.Valid() {
			want.Device = rootStat.Dev
		}
		if !known {
			return &RecoveryInventoryRefusal{Reason: "collection_unsupported_object", Path: relative}
		}
		if r.Type != "directory" {
			expected, ok := objects[relative]
			r.ContentSHA256 = expected.ContentSHA256
			if !ok || !sameCollectionResource(expected, r) {
				return &RecoveryInventoryRefusal{Reason: "collection_unregistered_object", Path: relative}
			}
			out = append(out, r)
			return nil
		}
		fd, held, e := openRebootCollectionDirectory(parent, name, want)
		if e != nil {
			return e
		}
		defer unix.Close(fd)
		if held.Ino != st.Ino || uint64(held.Dev) != uint64(st.Dev) {
			return ErrRecoveryRequired
		}
		out = append(out, r)
		names, e := rebootCollectionNames(fd, MaxRebootCollectionResources)
		if e != nil {
			return e
		}
		for _, child := range names {
			if e := walk(fd, child, relative+"/"+child, ObjectIdentity{}); e != nil {
				return e
			}
		}
		return nil
	}
	for _, id := range ownerIDs {
		if e = walk(fleetfd, id, "fleet/"+id, owners[id].Directory.Identity); e != nil {
			return nil, e
		}
	}
	for _, id := range collectionLiveRouteOperations(g, operations) {
		if e = walk(fleetfd, id+".json", liveRouteNodePath(id), ObjectIdentity{}); e != nil {
			return nil, e
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	// Refused here, before the intent and before any deletion: a larger
	// receipt could not be journaled or completed (CKP-13).
	if !rebootCollectionResourcesDeliverable(out) {
		return nil, &RecoveryInventoryRefusal{Reason: "collection_receipt_bound"}
	}
	if !validCollectionResources(c, g, out) {
		return nil, &RecoveryInventoryRefusal{Reason: "collection_inventory_mismatch"}
	}
	return out, nil
}

func rebootCollectionQuarantineAbsent(rootfd int, operation string) error {
	var st unix.Stat_t
	if e := unix.Fstatat(rootfd, rebootCollectionQuarantineName(operation), &st, unix.AT_SYMLINK_NOFOLLOW); !os.IsNotExist(e) {
		return ErrRecoveryRequired
	}
	return nil
}

// rebootCollectionRuntimeAbsent verifies that no current process can be an
// old-boot runtime or still pin collected storage: no process runs as a
// selected runtime UID, and no process root, cwd, executable, open descriptor
// or mapped file refers to a collected inode. It never signals a process.
func rebootCollectionRuntimeAbsent(ctx context.Context, procRoot string, resources []RebootCollectionResource, uids map[uint32]bool) error {
	identities := map[ObjectIdentity]bool{}
	for _, r := range resources {
		identities[r.Identity] = true
	}
	entries, e := os.ReadDir(procRoot)
	if e != nil {
		return ErrRecoveryRequired
	}
	self := strconv.Itoa(os.Getpid())
	pinned := func(name string) bool {
		var st unix.Stat_t
		return unix.Stat(name, &st) == nil && identities[ObjectIdentity{Device: uint64(st.Dev), Inode: st.Ino}]
	}
	for _, entry := range entries {
		if e := ctx.Err(); e != nil {
			return e
		}
		pid := entry.Name()
		if _, err := strconv.ParseUint(pid, 10, 31); err != nil || pid == self {
			continue
		}
		dir := filepath.Join(procRoot, pid)
		status, err := os.ReadFile(filepath.Join(dir, "status"))
		if err != nil {
			continue // exited during the scan
		}
		for _, line := range strings.Split(string(status), "\n") {
			if !strings.HasPrefix(line, "Uid:") {
				continue
			}
			for _, field := range strings.Fields(strings.TrimPrefix(line, "Uid:")) {
				if uid, err := strconv.ParseUint(field, 10, 32); err == nil && uids[uint32(uid)] {
					return &RecoveryInventoryRefusal{Reason: "collection_runtime_uid_present", Path: pid}
				}
			}
		}
		for _, link := range []string{"root", "cwd", "exe"} {
			if pinned(filepath.Join(dir, link)) {
				return &RecoveryInventoryRefusal{Reason: "collection_process_pin", Path: pid}
			}
		}
		if fds, err := os.ReadDir(filepath.Join(dir, "fd")); err == nil {
			for _, fd := range fds {
				if pinned(filepath.Join(dir, "fd", fd.Name())) {
					return &RecoveryInventoryRefusal{Reason: "collection_descriptor_pin", Path: pid}
				}
			}
		}
		if maps, err := os.Open(filepath.Join(dir, "maps")); err == nil {
			scanner := bufio.NewScanner(io.LimitReader(maps, 64<<20))
			scanner.Buffer(make([]byte, 0, 64<<10), 1<<20)
			for scanner.Scan() {
				fields := strings.Fields(scanner.Text())
				if len(fields) < 5 {
					continue
				}
				device := strings.SplitN(fields[3], ":", 2)
				inode, err := strconv.ParseUint(fields[4], 10, 64)
				if len(device) != 2 || err != nil || inode == 0 {
					continue
				}
				major, err1 := strconv.ParseUint(device[0], 16, 32)
				minor, err2 := strconv.ParseUint(device[1], 16, 32)
				if err1 == nil && err2 == nil && identities[ObjectIdentity{Device: unix.Mkdev(uint32(major), uint32(minor)), Inode: inode}] {
					maps.Close()
					return &RecoveryInventoryRefusal{Reason: "collection_mapped_pin", Path: pid}
				}
			}
			maps.Close()
		}
	}
	return nil
}

type rebootCollectionTop struct {
	original   string // relative to root
	name       string // name in the fleet directory
	quarantine string // name in the quarantine directory
}

func rebootCollectionTops(c RebootCollectionCommand, g RecoveryGraph) []rebootCollectionTop {
	var tops []rebootCollectionTop
	for _, id := range c.SelectedOwnerIDs {
		tops = append(tops, rebootCollectionTop{"fleet/" + id, id, "owner-" + id})
	}
	// SelectedOperationIDs keeps naming every graph route (B14). Only a
	// live route is renamed on its own; a retired one is inside its owner.
	for _, id := range collectionLiveRouteOperations(g, c.SelectedOperationIDs) {
		tops = append(tops, rebootCollectionTop{liveRouteNodePath(id), id + ".json", "route-" + id + ".json"})
	}
	return tops
}

func advanceRebootCollection(ctx context.Context, in RebootCollectionExecution, intent rebootCollectionIntent, haveMarker bool, marker rebootCollectionQuarantined, uids map[uint32]bool, procRoot string, authorize func() (GenerationObservation, error), write func(string, any, string) error, quarantinedName, resultName string, hook rebootCollectionHook) (RebootCollectionResult, error) {
	reached := hook.reached
	var empty RebootCollectionResult
	c, g := in.Command, in.Graph
	rootfd, e := openRebootRegisteredRoot(c.Registration)
	if e != nil {
		return empty, e
	}
	defer unix.Close(rootfd)
	live, e := collectionLiveResources(rootfd, intent.Resources)
	if e != nil {
		return empty, e
	}
	fleet := g.FleetDirectory.Identity
	fleet.Device = live[0].Identity.Device
	planned := map[string]RebootCollectionResource{}
	for _, r := range live {
		planned[r.Path] = r
	}
	tops := rebootCollectionTops(c, g)
	byQuarantine := map[string]rebootCollectionTop{}
	for _, top := range tops {
		if _, ok := planned[top.original]; !ok {
			return empty, ErrRecoveryRequired
		}
		byQuarantine[top.quarantine] = top
	}
	// Exclusive root lock: read-only inventories and diagnostics take shared
	// locks and are refused until this collection reaches a durable boundary.
	if unix.Flock(rootfd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return empty, ErrBusy
	}
	fleetfd, _, e := openRebootCollectionDirectory(rootfd, "fleet", fleet)
	if e != nil {
		return empty, e
	}
	defer unix.Close(fleetfd)
	exists := func(parent int, name string) (unix.Stat_t, bool, error) {
		var st unix.Stat_t
		e := unix.Fstatat(parent, name, &st, unix.AT_SYMLINK_NOFOLLOW)
		if os.IsNotExist(e) {
			return st, false, nil
		}
		return st, e == nil, e
	}
	qname := intent.Quarantine
	_, quarantinePresent, e := exists(rootfd, qname)
	if e != nil {
		return empty, ErrRecoveryRequired
	}
	if !quarantinePresent && !haveMarker {
		if _, e = authorize(); e != nil {
			return empty, e
		}
		if e = rebootCollectionRuntimeAbsent(ctx, procRoot, live, uids); e != nil {
			return empty, e
		}
		if e = durableNamespace("mkdir", "reboot-collection:quarantine", func() error {
			if err := checkCollectionMutation(ctx, in.Grant.Payload.ExpiresAt); err != nil {
				return err
			}
			return unix.Mkdirat(rootfd, qname, 0700)
		}); e != nil {
			return empty, e
		}
		if e = durableSyncDir(rootfd, "reboot-collection:root"); e != nil {
			return empty, e
		}
		reached("quarantine_created")
		quarantinePresent = true
	}
	qfd := -1
	var qIdentity ObjectIdentity
	if quarantinePresent {
		var qst unix.Stat_t
		want := marker.Quarantine
		if haveMarker {
			if want.Device != g.FleetDirectory.Identity.Device {
				return empty, ErrRecoveryRequired
			}
			want.Device = fleet.Device
		}
		qfd, qst, e = openRebootCollectionDirectory(rootfd, qname, want)
		if e != nil {
			return empty, e
		}
		defer unix.Close(qfd)
		qIdentity = ObjectIdentity{Device: uint64(qst.Dev), Inode: qst.Ino}
		if qst.Uid != 0 || qst.Mode&07777 != 0700 || qIdentity.Device != fleet.Device {
			return empty, ErrRecoveryRequired
		}
		for _, r := range live {
			if r.Identity == qIdentity {
				return empty, ErrRecoveryRequired
			}
		}
		names, e := rebootCollectionNames(qfd, len(tops))
		if e != nil {
			return empty, e
		}
		for _, name := range names {
			if _, ok := byQuarantine[name]; !ok {
				return empty, &RecoveryInventoryRefusal{Reason: "collection_foreign_quarantine_entry", Path: qname + "/" + name}
			}
		}
	}

	// Content observations never survive a process restart. Rehash every
	// surviving regular file on replay, even after a durable marker.
	verified := make(map[string]unix.Stat_t)
	prove := func(complete bool) error {
		proofCtx, cancel := context.WithDeadline(ctx, in.Grant.Payload.ExpiresAt)
		defer cancel()
		if err := verifyRebootCollectionQuarantine(proofCtx, qfd, tops, planned, complete, verified, hook); err != nil {
			return err
		}
		return proofCtx.Err()
	}
	if !haveMarker {
		if _, e = authorize(); e != nil {
			return empty, e
		}
		if e = rebootCollectionRuntimeAbsent(ctx, procRoot, live, uids); e != nil {
			return empty, e
		}
		for _, top := range tops {
			want := planned[top.original]
			original, atOriginal, e := exists(fleetfd, top.name)
			if e != nil {
				return empty, ErrRecoveryRequired
			}
			moved, inQuarantine, e := exists(qfd, top.quarantine)
			if e != nil {
				return empty, ErrRecoveryRequired
			}
			switch {
			case atOriginal && !inQuarantine:
				if !collectionStatMatches(want, original) {
					return empty, &RecoveryInventoryRefusal{Reason: "collection_original_changed", Path: top.original}
				}
				if e = durableNamespace("rename", "reboot-collection:"+top.quarantine, func() error {
					if err := checkCollectionMutation(ctx, in.Grant.Payload.ExpiresAt); err != nil {
						return err
					}
					return unix.Renameat2(fleetfd, top.name, qfd, top.quarantine, unix.RENAME_NOREPLACE)
				}); e != nil {
					return empty, e
				}
				reached("renamed:" + top.quarantine)
				if moved, inQuarantine, e = exists(qfd, top.quarantine); e != nil || !inQuarantine || !collectionStatMatches(want, moved) {
					return empty, ErrRecoveryRequired
				}
			case !atOriginal && inQuarantine:
				if !collectionStatMatches(want, moved) {
					return empty, &RecoveryInventoryRefusal{Reason: "collection_quarantine_changed", Path: top.original}
				}
			default:
				// Both names present, or an unexplained absence before the
				// quarantine was proven complete: never guess, keep every hold.
				return empty, &RecoveryInventoryRefusal{Reason: "collection_unexplained_state", Path: top.original}
			}
		}
		for i, fd := range []int{fleetfd, qfd, rootfd} {
			if e = durableSyncDir(fd, "reboot-collection:"+[]string{"fleet", "quarantine", "root"}[i]); e != nil {
				return empty, e
			}
		}
		reached("renames_synced")
		if e = prove(true); e != nil {
			return empty, e
		}
		qIdentity.Device = g.FleetDirectory.Identity.Device
		marker = rebootCollectionQuarantined{Version: 1, IntentSHA256: rebootHash("collection-intent", intent), Quarantine: qIdentity}
		if e = write(quarantinedName, marker, "quarantined"); e != nil {
			return empty, e
		}
	} else {
		// After the marker every planned name is owned by the quarantine. An
		// object reappearing at an original name is not this collection's.
		for _, top := range tops {
			if _, atOriginal, e := exists(fleetfd, top.name); e != nil || atOriginal {
				return empty, &RecoveryInventoryRefusal{Reason: "collection_original_reappeared", Path: top.original}
			}
		}
	}

	if quarantinePresent {
		if _, e = authorize(); e != nil {
			return empty, e
		}
		if e = rebootCollectionRuntimeAbsent(ctx, procRoot, live, uids); e != nil {
			return empty, e
		}
		if haveMarker {
			if e = prove(false); e != nil {
				return empty, e
			}
		}
		if e = deleteRebootCollectionQuarantine(ctx, in, qfd, tops, planned, verified, reached); e != nil {
			return empty, e
		}
		if e = durableNamespace("rmdir", "reboot-collection:quarantine", func() error {
			if err := checkCollectionMutation(ctx, in.Grant.Payload.ExpiresAt); err != nil {
				return err
			}
			return unix.Unlinkat(rootfd, qname, unix.AT_REMOVEDIR)
		}); e != nil {
			return empty, e
		}
		if e = durableSyncDir(rootfd, "reboot-collection:root"); e != nil {
			return empty, e
		}
		reached("quarantine_removed")
	} else if e = durableSyncDir(rootfd, "reboot-collection:root-replay"); e != nil {
		// A replay after the marker found the quarantine already removed:
		// the earlier rmdir may have outlived its process, or its root
		// fsync failed, so the removal is made durable before the receipt.
		return empty, e
	}
	if _, present, e := exists(rootfd, qname); e != nil || present {
		return empty, ErrRecoveryRequired
	}
	for _, top := range tops {
		if _, atOriginal, e := exists(fleetfd, top.name); e != nil || atOriginal {
			return empty, ErrRecoveryRequired
		}
	}
	current, e := authorize()
	if e != nil {
		return empty, e
	}
	result := NewRebootCollectionResult(c, g, intent.Resources, marker.Quarantine, current.Generation, time.Now().UTC())
	if !result.ValidFor(c, g) || result.IntentSHA256 != marker.IntentSHA256 || result.QuarantinedSHA256 != rebootHash("collection-quarantined", marker) {
		return empty, ErrRecoveryRequired
	}
	if e = write(resultName, result, "result"); e != nil {
		return empty, e
	}
	return result, nil
}

// quarantinePath maps a quarantine-relative name back to its planned path.
func rebootCollectionPlannedPath(tops map[string]rebootCollectionTop, relative string) (string, bool) {
	first, rest, nested := strings.Cut(relative, "/")
	top, ok := tops[first]
	if !ok {
		return "", false
	}
	if !nested {
		return top.original, true
	}
	return top.original + "/" + rest, true
}

// Before the durable marker the entire tree must be present. After it,
// only absence is permitted as evidence of interrupted deletion.
func verifyRebootCollectionQuarantine(ctx context.Context, qfd int, tops []rebootCollectionTop, planned map[string]RebootCollectionResource, complete bool, verified map[string]unix.Stat_t, hook rebootCollectionHook) error {
	index := map[string]rebootCollectionTop{}
	for _, top := range tops {
		index[top.quarantine] = top
	}
	seen := 0
	var remaining int64 = recoveryInventoryBytes
	var walk func(fd int, prefix string) error
	walk = func(fd int, prefix string) error {
		if e := ctx.Err(); e != nil {
			return e
		}
		names, e := rebootCollectionNames(fd, MaxRebootCollectionResources)
		if e != nil {
			return e
		}
		for _, name := range names {
			relative := name
			if prefix != "" {
				relative = prefix + "/" + name
			}
			original, ok := rebootCollectionPlannedPath(index, relative)
			want, known := planned[original]
			var st unix.Stat_t
			if !ok || !known || unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || !collectionStatMatches(want, st) {
				return &RecoveryInventoryRefusal{Reason: "collection_quarantine_mismatch", Path: original}
			}
			seen++
			if want.Type == "file" {
				if st.Size < 0 || st.Size > remaining {
					return ErrRecoveryRequired
				}
				remaining -= st.Size
				if err := verifyQuarantinedFile(ctx, fd, name, st, want.ContentSHA256, hook); err != nil {
					return err
				}
				verified[original] = st
			}
			if want.Type == "directory" {
				child, _, e := openRebootCollectionDirectory(fd, name, want.Identity)
				if e != nil {
					return e
				}
				e = walk(child, relative)
				unix.Close(child)
				if e != nil {
					return e
				}
			}
		}
		return nil
	}
	if e := walk(qfd, ""); e != nil {
		return e
	}
	if complete && seen != len(planned) {
		return &RecoveryInventoryRefusal{Reason: "collection_quarantine_incomplete"}
	}
	return nil
}

// Only tests observe read progress. The production reader and byte limit
// remain unchanged, and the hook cannot substitute bytes or alter a digest.
type rebootCollectionReadObserver struct {
	io.Reader
	name string
	hook rebootCollectionHook
}

func (r rebootCollectionReadObserver) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if n > 0 {
		r.hook("read:" + r.name + ":" + strconv.Itoa(n))
	}
	return n, err
}

// Use the inventory reader's pin-first open and ignore only access time.
func verifyQuarantinedFile(ctx context.Context, parent int, name string, before unix.Stat_t, digest string, hook rebootCollectionHook) error {
	fd, err := openInventoryRegularOrDirectory(parent, name, before)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), name)
	defer file.Close()
	h := sha256.New()
	reader := io.LimitReader(file, before.Size+1)
	if hook != nil {
		reader = rebootCollectionReadObserver{reader, name, hook}
	}
	n, err := io.Copy(h, &inventoryContextReader{ctx: ctx, reader: reader})
	if err != nil {
		return err
	}
	var after, named unix.Stat_t
	if n != before.Size || hex.EncodeToString(h.Sum(nil)) != digest || unix.Fstat(fd, &after) != nil || !inventorySameStat(before, after) ||
		unix.Fstatat(parent, name, &named, unix.AT_SYMLINK_NOFOLLOW) != nil || !inventorySameStat(before, named) {
		return ErrRecoveryRequired
	}
	return ctx.Err()
}

// A parent directory may have been entered before a long child walk or
// fsync. Check again at the actual mutation, including the final rmdir.
func checkCollectionMutation(ctx context.Context, expiresAt time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !time.Now().UTC().Before(expiresAt) {
		return ErrRecoveryRequired
	}
	return nil
}

// deleteRebootCollectionQuarantine removes only planned objects, children
// first, through held directory descriptors. Each unlink rechecks the exact
// planned identity; each emptied directory is fsynced before its own removal.
// A foreign, replaced or hard-linked object stops deletion and stays in place.
func deleteRebootCollectionQuarantine(ctx context.Context, in RebootCollectionExecution, qfd int, tops []rebootCollectionTop, planned map[string]RebootCollectionResource, verified map[string]unix.Stat_t, reached func(string)) error {
	index := map[string]rebootCollectionTop{}
	for _, top := range tops {
		index[top.quarantine] = top
	}
	var remove func(fd int, prefix string) error
	remove = func(fd int, prefix string) error {
		names, e := rebootCollectionNames(fd, MaxRebootCollectionResources)
		if e != nil {
			return e
		}
		for _, name := range names {
			if e := checkCollectionMutation(ctx, in.Grant.Payload.ExpiresAt); e != nil {
				return e
			}
			relative := name
			if prefix != "" {
				relative = prefix + "/" + name
			}
			original, ok := rebootCollectionPlannedPath(index, relative)
			want, known := planned[original]
			var st unix.Stat_t
			if !ok || !known || unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || !collectionStatMatches(want, st) || (want.Type == "file" && !inventorySameStat(verified[original], st)) {
				return &RecoveryInventoryRefusal{Reason: "collection_delete_mismatch", Path: original}
			}
			if want.Type == "directory" {
				child, _, e := openRebootCollectionDirectory(fd, name, want.Identity)
				if e != nil {
					return e
				}
				e = remove(child, relative)
				if e == nil {
					e = durableSyncDir(child, "reboot-collection-dir:"+relative)
				}
				unix.Close(child)
				if e != nil {
					return e
				}
				if unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || !collectionStatMatches(want, st) {
					return &RecoveryInventoryRefusal{Reason: "collection_delete_mismatch", Path: original}
				}
				if e = durableNamespace("rmdir", "reboot-collection:"+relative, func() error {
					if err := checkCollectionMutation(ctx, in.Grant.Payload.ExpiresAt); err != nil {
						return err
					}
					return unix.Unlinkat(fd, name, unix.AT_REMOVEDIR)
				}); e != nil {
					return e
				}
			} else if e = durableNamespace("unlink", "reboot-collection:"+relative, func() error {
				if err := checkCollectionMutation(ctx, in.Grant.Payload.ExpiresAt); err != nil {
					return err
				}
				return unix.Unlinkat(fd, name, 0)
			}); e != nil {
				return e
			}
			reached("deleted:" + original)
		}
		return durableSyncDir(fd, "reboot-collection-dir:"+prefix)
	}
	return remove(qfd, "")
}
