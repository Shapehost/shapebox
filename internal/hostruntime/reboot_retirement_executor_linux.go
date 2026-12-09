//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

type rebootRootFence struct {
	Version int                    `json:"version"`
	NodeID  string                 `json:"node_id"`
	Root    RecoveryRootDescriptor `json:"root"`
}
type rebootRetirementIntent struct {
	Version       int                     `json:"version"`
	Command       RebootRetirementCommand `json:"command"`
	CommandSHA256 string                  `json:"command_sha256"`
	GraphSHA256   string                  `json:"graph_sha256"`
}

// readRebootJournal pins a protected regular file before reading and completes
// both durability boundaries on replay. No private graph payload is persisted.
func readRebootJournal(dirfd int, name string, out any) error {
	var st unix.Stat_t
	if e := unix.Fstatat(dirfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); e != nil {
		return e
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 || st.Gid != uint32(os.Getegid()) || st.Mode&07777 != 0600 || st.Nlink != 1 || st.Size <= 0 || st.Size > MaxRebootContractBytes {
		return ErrRecoveryRequired
	}
	fd, e := openInventoryRegularOrDirectory(dirfd, name, st)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	raw, e := io.ReadAll(io.LimitReader(f, MaxRebootContractBytes+1))
	if e != nil {
		return e
	}
	if decode(raw, out) != nil {
		return ErrRecoveryRequired
	}
	canonical, e := json.Marshal(out)
	if e != nil || string(raw) != string(canonical) {
		return ErrRecoveryRequired
	}
	if e = durableSyncFile(f, "read:"+name); e != nil {
		return e
	}
	var after, named unix.Stat_t
	if unix.Fstat(fd, &after) != nil || unix.Fstatat(dirfd, name, &named, unix.AT_SYMLINK_NOFOLLOW) != nil || !inventorySameStat(st, after) || !inventorySameStat(st, named) {
		return ErrRecoveryRequired
	}
	return durableSyncDir(dirfd, "read:"+name)
}

func retireRegisteredRoot(ctx context.Context, p RebootRecoveryPolicy, in RebootRetirementExecution, observe func(context.Context) (GenerationObservation, error)) (RebootRetirementResult, error) {
	return retireRegisteredRootWithJournalHook(ctx, p, in, observe, nil)
}

// The per-call hook is used only by subprocess crash tests; production callers
// always use the wrapper above with no hook or mutable global fault state.
func retireRegisteredRootWithJournalHook(ctx context.Context, p RebootRecoveryPolicy, in RebootRetirementExecution, observe func(context.Context) (GenerationObservation, error), hook func(string, string)) (RebootRetirementResult, error) {
	return retireRegisteredRootWithPreparation(ctx, p, in, observe, hook, nil)
}

func retireRegisteredRootWithPreparation(ctx context.Context, p RebootRecoveryPolicy, in RebootRetirementExecution, observe func(context.Context) (GenerationObservation, error), hook func(string, string), prepared *rebootPreparationHandoff) (RebootRetirementResult, error) {
	// Step 2 gate (design §7): no version 3 retirement before any observation,
	// lock or journal.
	if e := RebootRetirementV3Refusal(in.Command, in.Graph); e != nil {
		return RebootRetirementResult{}, e
	}
	authorize := func(current GenerationObservation, now time.Time) error {
		return p.authorize(in.Command, in.Graph, in.Grant, current, now)
	}
	if prepared != nil {
		authorize = func(current GenerationObservation, now time.Time) error {
			return p.authorizeScope(in.Command, in.Graph, in.Grant, current, now, executiongrant.RebootPreparationScope, in.Command.SHA256For(in.Graph))
		}
	}
	var result RebootRetirementResult
	if ctx == nil || observe == nil || os.Geteuid() != 0 {
		return result, ErrInvalid
	}
	current, e := observe(ctx)
	if e != nil {
		return result, e
	}
	if e = authorize(current, time.Now().UTC()); e != nil {
		return result, e
	}
	// Configuration, not the command, chooses the only writable state directory.
	statefd, e := openOwnershipPath(p.StateDirectory, unix.O_RDONLY|unix.O_DIRECTORY)
	if e != nil {
		return result, e
	}
	state := os.NewFile(uintptr(statefd), p.StateDirectory)
	defer state.Close()
	stateIdentity, st, e := ownershipObjectFD(statefd)
	if e != nil || stateIdentity != p.StateDirectoryIdentity || st.Uid != 0 || st.Gid != uint32(os.Getegid()) || st.Mode&07777 != 0700 {
		return result, ErrRecoveryRequired
	}
	if unix.Flock(statefd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return result, ErrBusy
	}
	c, g := in.Command, in.Graph
	root := c.Registration.Root.Components[len(c.Registration.Root.Components)-1].Path
	dir := filepath.Join(p.StateDirectory, rebootRootKey(root))
	if dir == root || strings.HasPrefix(dir, root+"/") || strings.HasPrefix(root, p.StateDirectory+"/") {
		return result, ErrInvalid
	}
	_, e = inspectRecoveryInventoryPinned(ctx, recoveryInventoryFromCommand(c, g), func(observed RecoveryGraph, revalidate func() error) error {
		if observed.SHA256() != g.SHA256() {
			return ErrRecoveryRequired
		}
		fresh, e := observe(ctx)
		if e != nil {
			return e
		}
		if e = authorize(fresh, time.Now().UTC()); e != nil {
			return e
		}
		if prepared != nil {
			authorize, e = prepared.ready(ctx, fresh)
			if e != nil {
				return e
			}
			fresh, e = observe(ctx)
			if e != nil {
				return e
			}
			if e = authorize(fresh, time.Now().UTC()); e != nil {
				return e
			}
		}
		if prepared != nil {
			if e := revalidate(); e != nil {
				return e
			}
		}
		// Preparation can retain this FD across requests. Recheck its configured
		// pathname before even creating a directory in the pinned registry.
		namedStateFD, err := openOwnershipPath(p.StateDirectory, unix.O_RDONLY|unix.O_DIRECTORY)
		if err != nil {
			return ErrRecoveryRequired
		}
		namedIdentity, namedMetadata, err := ownershipObjectFD(namedStateFD)
		unix.Close(namedStateFD)
		if err != nil || namedIdentity != stateIdentity || namedMetadata.Uid != st.Uid || namedMetadata.Gid != st.Gid || namedMetadata.Mode != st.Mode {
			return ErrRecoveryRequired
		}
		// Retained root/fleet/owner locks still exclude all ordinary writers here.
		created := false
		if e = durableNamespace("mkdir", "reboot-root", func() error { return unix.Mkdirat(statefd, rebootRootKey(root), 0700) }); e == nil {
			created = true
		} else if !os.IsExist(e) {
			return e
		}
		// The registry directory's own entry must be durable before anything
		// inside it counts, including on replay: a run that died (or whose
		// fsync failed) after mkdir leaves a name a power cut can remove
		// together with every fence, intent and result published in it.
		if e = durableSyncDir(statefd, "reboot-root"); e != nil {
			return e
		}
		dirfd, e := unix.Openat(statefd, rebootRootKey(root), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if e != nil {
			return e
		}
		defer unix.Close(dirfd)
		identity, metadata, e := ownershipObjectFD(dirfd)
		if e != nil || metadata.Uid != 0 || metadata.Gid != uint32(os.Getegid()) || metadata.Mode&07777 != 0700 {
			return ErrRecoveryRequired
		}
		checkNamed := func() error {
			fd, e := openOwnershipPath(p.StateDirectory, unix.O_RDONLY|unix.O_DIRECTORY)
			if e != nil {
				return ErrRecoveryRequired
			}
			actual, currentState, e := ownershipObjectFD(fd)
			unix.Close(fd)
			if e != nil || actual != stateIdentity || currentState.Uid != st.Uid || currentState.Gid != st.Gid || currentState.Mode != st.Mode {
				return ErrRecoveryRequired
			}

			var named unix.Stat_t
			if unix.Fstatat(statefd, rebootRootKey(root), &named, unix.AT_SYMLINK_NOFOLLOW) != nil || named.Mode&unix.S_IFMT != unix.S_IFDIR || named.Dev != identity.Device || named.Ino != identity.Inode || named.Uid != metadata.Uid || named.Gid != metadata.Gid || named.Mode != metadata.Mode {
				return ErrRecoveryRequired
			}
			return nil
		}
		write := func(name string, value any) error {
			if prepared != nil {
				if e := revalidate(); e != nil {
					return e
				}
			}
			if e := ctx.Err(); e != nil {
				return e
			}
			observed, e := observe(ctx)
			if e != nil {
				return e
			}
			if e = authorize(observed, time.Now().UTC()); e != nil {
				return e
			}
			if e := checkNamed(); e != nil {
				return e
			}
			if e := writeRebootJournalWithHook(dirfd, name, value, hook); e != nil {
				return e
			}
			return checkNamed()
		}
		fence := rebootRootFence{1, p.NodeID, c.Registration.Root}
		if created {
			if e = write("root.json", fence); e != nil {
				return e
			}
		} else {
			var previous rebootRootFence
			if e = readRebootJournal(dirfd, "root.json", &previous); os.IsNotExist(e) {
				// A crash after durable directory creation may precede root publication.
				// Recover only an empty pinned directory, never unidentified contents.
				duplicate, openErr := unix.Openat(dirfd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
				if openErr != nil {
					return openErr
				}
				directory := os.NewFile(uintptr(duplicate), "empty recovery registry")
				names, readErr := directory.Readdirnames(1)
				directory.Close()
				if (readErr != nil && readErr != io.EOF) || len(names) != 0 {
					return ErrRecoveryRequired
				}
				if e = write("root.json", fence); e != nil {
					return e
				}
				previous = fence
			} else if e != nil {
				return e
			}
			a, _ := json.Marshal(previous)
			b, _ := json.Marshal(fence)
			if string(a) != string(b) {
				return ErrRecoveryRequired
			}
		}
		duplicate, e := unix.Openat(dirfd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		f := os.NewFile(uintptr(duplicate), "retirement state")
		if e != nil {
			return e
		}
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
			if name == "root.json" {
				continue
			}
			// Collection journals of already retired machines are validated by
			// the collection executor; they never satisfy or alter retirement.
			if rebootCollectionJournalName(name) && !entry.IsDir() {
				continue
			}
			id := strings.TrimSuffix(strings.TrimSuffix(name, ".intent.json"), ".result.json")
			if !operationPattern.MatchString(id) || (name != id+".intent.json" && name != id+".result.json") || entry.IsDir() {
				return ErrRecoveryRequired
			}
		}
		intents := map[string]rebootRetirementIntent{}
		results := map[string]RebootRetirementResult{}
		for _, entry := range entries {
			name := entry.Name()
			if strings.HasSuffix(name, ".intent.json") {
				var prior rebootRetirementIntent
				if e := readRebootJournal(dirfd, name, &prior); e != nil {
					return e
				}
				id := strings.TrimSuffix(name, ".intent.json")
				if prior.Version != 1 || prior.Command.OperationID != id || !prior.Command.ValidFor(g) || prior.CommandSHA256 != prior.Command.SHA256For(g) || prior.GraphSHA256 != g.SHA256() || prior.Command.Registration.NodeID != p.NodeID {
					return ErrRecoveryRequired
				}
				intents[id] = prior
			} else if strings.HasSuffix(name, ".result.json") {
				var prior RebootRetirementResult
				if e := readRebootJournal(dirfd, name, &prior); e != nil {
					return e
				}
				results[strings.TrimSuffix(name, ".result.json")] = prior
			}
		}
		for id, prior := range results {
			intent, ok := intents[id]
			if !ok || !prior.ValidFor(intent.Command, g) || prior.RetirementJournalSHA256 != rebootHash("retirement-intent", intent) {
				return ErrRecoveryRequired
			}
		}

		// Validate the signed predecessor chain before admitting replacement intent.
		// Supersession never removes prior journal files or reopens ordinary work.
		commands := map[string]RebootRetirementCommand{}
		for id, intent := range intents {
			commands[id] = intent.Command
		}
		commands[c.OperationID] = c
		superseded := map[string]string{}
		for id, command := range commands {
			if command.Predecessor == nil {
				continue
			}
			priorID := command.Predecessor.OperationID
			if other, ok := superseded[priorID]; ok && other != id {
				return ErrRecoveryRequired
			}
			superseded[priorID] = id
			if prior, ok := commands[priorID]; ok && !command.Supersedes(prior, g) {
				return ErrRecoveryRequired
			}
		}
		if _, old := superseded[c.OperationID]; old {
			return ErrRecoveryRequired
		}
		epochs := map[int64]string{}
		_, replay := intents[c.OperationID]
		for id, prior := range intents {
			if priorID, duplicate := epochs[prior.Command.FenceEpoch]; duplicate && priorID != id {
				return ErrRecoveryRequired
			}
			epochs[prior.Command.FenceEpoch] = id
			if !replay && prior.Command.FenceEpoch >= c.FenceEpoch {
				return ErrRecoveryRequired
			}
			_, replaced := superseded[id]
			if _, complete := results[id]; !complete && id != c.OperationID && !replaced {
				return ErrRecoveryRequired
			}
			if id != c.OperationID && prior.Command.MachineID == c.MachineID && !replaced {
				return ErrRecoveryRequired
			}
		}
		if e := checkNamed(); e != nil {
			return e
		}
		intent := rebootRetirementIntent{1, c, c.SHA256For(g), g.SHA256()}
		var previous rebootRetirementIntent
		e = readRebootJournal(dirfd, c.OperationID+".intent.json", &previous)
		if os.IsNotExist(e) {
			if len(entries) > 2047 {
				return ErrRecoveryRequired
			}
			if !time.Now().UTC().Before(c.Registration.ExpiresAt) {
				return ErrInvalid
			}
			if e = write(c.OperationID+".intent.json", intent); e != nil {
				return e
			}
		} else if e != nil {
			return e
		} else {
			a, _ := json.Marshal(previous)
			b, _ := json.Marshal(intent)
			if string(a) != string(b) {
				return ErrRecoveryRequired
			}
		}
		if e = readRebootJournal(dirfd, c.OperationID+".result.json", &result); e == nil {
			if !result.ValidFor(c, g) {
				return ErrRecoveryRequired
			}
			return nil
		} else if !os.IsNotExist(e) {
			return e
		}
		// New completion must still possess a live grant after durable intent.
		fresh, e = observe(ctx)
		if e != nil {
			return e
		}
		if e = authorize(fresh, time.Now().UTC()); e != nil {
			return e
		}
		result = RebootRetirementResult{Version: c.Version, CommandSHA256: c.SHA256For(g), RetirementJournalSHA256: rebootHash("retirement-intent", intent), CurrentGeneration: fresh.Generation, TerminationBasis: "authenticated_same_node_boot_transition", ProcessStateLost: true, CompletedAt: time.Now().UTC()}
		if !result.ValidFor(c, g) {
			return ErrInvalid
		}
		return write(c.OperationID+".result.json", result)
	})
	if e != nil {
		return RebootRetirementResult{}, e
	}
	return result, nil
}

func writeRebootJournal(dirfd int, name string, value any) error {
	return writeRebootJournalWithHook(dirfd, name, value, nil)
}
func writeRebootJournalWithHook(dirfd int, name string, value any, hook func(string, string)) error {
	reached := func(stage string) {
		if hook != nil {
			hook(name, stage)
		}
	}
	raw, e := json.Marshal(value)
	if e != nil {
		return e
	}
	if len(raw) > MaxRebootContractBytes {
		return ErrInvalid
	}
	fd, e := unix.Openat(dirfd, ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0600)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), name)
	reached("opened")
	if _, e = durableWriter(f, "reboot:"+name).Write(raw); e != nil {
		f.Close()
		return e
	}
	reached("written")
	if e = durableSyncFile(f, "reboot:"+name); e != nil {
		f.Close()
		return e
	}
	reached("file_synced")
	// Publish only complete, fsynced bytes. A crash before exclusive linking
	// leaves no named partial intent that could permanently poison replay.
	if e = durableNamespace("link", "reboot:"+name, func() error { return unix.Linkat(fd, "", dirfd, name, unix.AT_EMPTY_PATH) }); e != nil {
		f.Close()
		return e
	}
	reached("linked")
	if e = f.Close(); e != nil {
		return e
	}
	if e = durableSyncDir(dirfd, "reboot:"+name); e != nil {
		return e
	}
	reached("directory_synced")
	return nil
}

// RecoveryRegistryIdentity pins the root-private directory configured by the
// administrator. Persist this identity in config to refuse path replacement
// across helper restarts as well as between requests.
func RecoveryRegistryIdentity(path string) (ObjectIdentity, error) {
	fd, e := openOwnershipPath(path, unix.O_RDONLY|unix.O_DIRECTORY)
	if e != nil {
		return ObjectIdentity{}, e
	}
	defer unix.Close(fd)
	identity, st, e := ownershipObjectFD(fd)
	if e != nil || st.Uid != 0 || st.Gid != uint32(os.Getegid()) || st.Mode&07777 != 0700 {
		return ObjectIdentity{}, ErrRecoveryRequired
	}
	return identity, nil
}

func recoveryRegistryHasFence(path string, expected ObjectIdentity, key string) (bool, error) {
	fd, e := openOwnershipPath(path, unix.O_RDONLY|unix.O_DIRECTORY)
	if e != nil {
		return false, e
	}
	defer unix.Close(fd)
	identity, st, e := ownershipObjectFD(fd)
	if e != nil || identity != expected || st.Uid != 0 || st.Gid != uint32(os.Getegid()) || st.Mode&07777 != 0700 {
		return false, ErrRecoveryRequired
	}
	var entry unix.Stat_t
	e = unix.Fstatat(fd, key, &entry, unix.AT_SYMLINK_NOFOLLOW)
	if e != nil && !os.IsNotExist(e) {
		return false, e
	}
	named, namedErr := RecoveryRegistryIdentity(path)
	if namedErr != nil || named != expected {
		return false, ErrRecoveryRequired
	}
	return e == nil, nil
}
