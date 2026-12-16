package checkpoint

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// OrdinaryTerminalPublicationStages names only this authority's unpublished
// scratch. These names confer no collection or artifact-removal authority.
func OrdinaryTerminalPublicationStages(id string, a OrdinaryTerminalCollectionAuthority) []string {
	if !storeID.MatchString(id) || !a.Valid() {
		return nil
	}
	raw, _ := json.Marshal(a)
	sum := sha256.Sum256(append([]byte("agents-cloud/ordinary-terminal-publication/v1\x00"), raw...))
	prefix := ".ordinary-collection-" + id + "-" + hex.EncodeToString(sum[:])
	return []string{prefix + "-intent.stage", prefix + "-receipt.stage"}
}

// ValidateOrdinaryTerminalPublicationStage checks only the protected scratch
// object. Typed bytes are checked against reconstructed authority on mutation.
func (s *Reader) ValidateOrdinaryTerminalPublicationStage(ctx context.Context, id string, a OrdinaryTerminalCollectionAuthority, name string) error {
	names := OrdinaryTerminalPublicationStages(id, a)
	if len(names) != 2 || name != names[0] && name != names[1] {
		return ErrInvalid
	}
	return s.withLocked(ctx, func(root int) error {
		if name == names[1] {
			if err := ordinaryReceiptStagePreflight(root, id, a); err != nil {
				return err
			}
		}
		target := id + ".ordinary-collection-intent.json"
		if name == names[1] {
			target = id + ".ordinary-collected.json"
		}
		var targetStat unix.Stat_t
		if err := unix.Fstatat(root, target, &targetStat, unix.AT_SYMLINK_NOFOLLOW); err != unix.ENOENT {
			return ErrRecoveryRequired
		}
		f, err := ordinaryPublicationFile(root, name, false)
		if err != nil {
			return err
		}
		return f.Close()
	})
}

// Receipt staging is created only after the checkpoint directory removal and
// its parent fsync. Any surviving payload name (including a replacement object)
// therefore makes a receipt stage impossible, even if its typed bytes are valid.
// Refuse before publishing an intent or deleting any remaining payload. With the
// directory absent, the publisher still validates exact authority and typed
// bytes before touching scratch, preserving a complete staged receipt's time.
func ordinaryReceiptStagePreflight(root int, id string, a OrdinaryTerminalCollectionAuthority) error {
	stages := OrdinaryTerminalPublicationStages(id, a)
	if len(stages) != 2 {
		return ErrInvalid
	}
	var st unix.Stat_t
	if err := unix.Fstatat(root, stages[1], &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if err == unix.ENOENT {
			return nil
		}
		return err
	}
	if err := unix.Fstatat(root, id, &st, unix.AT_SYMLINK_NOFOLLOW); err != unix.ENOENT {
		return ErrRecoveryRequired
	}
	f, err := ordinaryPublicationFile(root, stages[1], false)
	if err != nil {
		return err
	}
	return f.Close()
}

func ordinaryPublicationFile(root int, name string, create bool) (*os.File, error) {
	var named unix.Stat_t
	if !create {
		if err := unix.Fstatat(root, name, &named, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return nil, err
		}
		if !ordinaryPublicationStat(named) {
			return nil, ErrRecoveryRequired
		}
	}
	flags := unix.O_RDWR | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
	if create {
		flags |= unix.O_CREAT | unix.O_EXCL
	}
	fd, err := unix.Openat(root, name, flags, 0600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || !ordinaryPublicationStat(st) || !create && (named.Dev != st.Dev || named.Ino != st.Ino) {
		f.Close()
		return nil, ErrRecoveryRequired
	}
	return f, nil
}

func ordinaryPublicationStat(st unix.Stat_t) bool {
	return st.Mode == unix.S_IFREG|0600 && st.Uid == uint32(os.Geteuid()) && st.Gid == uint32(os.Getegid()) && st.Nlink == 1 && st.Size >= 0 && st.Size <= 128<<10
}

func ordinaryPublicationNames(root int, id string, a OrdinaryTerminalCollectionAuthority) error {
	fd, err := unix.Openat(root, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), "ordinary-publication-inventory")
	defer f.Close()
	names, err := f.Readdirnames(8193)
	if err != nil && err != io.EOF {
		return err
	}
	if len(names) > 8192 {
		return ErrRecoveryRequired
	}
	allowed := OrdinaryTerminalPublicationStages(id, a)
	for _, name := range names {
		if strings.HasPrefix(name, ".ordinary-collection-"+id+"-") && name != allowed[0] && name != allowed[1] {
			return ErrRecoveryRequired
		}
	}
	return nil
}

func writeOrdinaryPublication(root int, id string, a OrdinaryTerminalCollectionAuthority, kind string, value any, hook func(string) error) error {
	stages := OrdinaryTerminalPublicationStages(id, a)
	if len(stages) != 2 {
		return ErrInvalid
	}
	index := 0
	target := id + ".ordinary-collection-intent.json"
	if kind == "receipt" {
		index = 1
		target = id + ".ordinary-collected.json"
	} else if kind != "intent" {
		return ErrInvalid
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if len(raw) > 128<<10 {
		return ErrInvalid
	}
	stage := stages[index]
	f, err := ordinaryPublicationFile(root, stage, true)
	if err == unix.EEXIST {
		f, err = ordinaryPublicationFile(root, stage, false)
	}
	if err != nil {
		return err
	}
	defer f.Close()
	boundary := func(step string) error {
		if hook != nil {
			return hook("publish-" + kind + "-" + step)
		}
		return nil
	}
	if err = boundary("opened"); err != nil {
		return err
	}
	old, err := io.ReadAll(io.LimitReader(f, 128<<10+1))
	if err != nil {
		return err
	}
	if len(old) > 0 && !bytes.Equal(old, raw) {
		if kind == "receipt" {
			var prior OrdinaryTerminalCollectionReceipt
			if json.Unmarshal(old, &prior) == nil && prior.Valid() {
				want := value.(*OrdinaryTerminalCollectionReceipt)
				canonical, _ := json.Marshal(prior)
				if (!bytes.Equal(old, append(canonical, '\n')) && !bytes.Equal(old, canonical)) || prior.CollectedAt.After(time.Now().UTC()) || prior.Authority != a || prior.Manifest.SHA256() != want.Manifest.SHA256() || OwnershipSHA256(prior.Ownership) != OwnershipSHA256(want.Ownership) {
					return ErrRecoveryRequired
				}
				*want = prior
				raw = append(canonical, '\n')
			} else if !ordinaryReceiptPrefix(old, raw) {
				return ErrRecoveryRequired
			}
		} else if !bytes.HasPrefix(raw, old) {
			return ErrRecoveryRequired
		}
	}
	// Only an unpublished, single-link, exact-authority scratch file is rewritten.
	// No published name is opened for writing or replaced.
	if !bytes.Equal(old, raw) {
		if err = f.Truncate(0); err != nil {
			return err
		}
		if _, err = f.Seek(0, 0); err != nil {
			return err
		}
		half := len(raw) / 2
		w := durableWriter(f, "ordinary-publication-"+kind)
		if _, err = w.Write(raw[:half]); err != nil {
			return err
		}
		if err = boundary("partial"); err != nil {
			return err
		}
		if _, err = w.Write(raw[half:]); err != nil {
			return err
		}
		if err = boundary("written"); err != nil {
			return err
		}
	}
	if err = syncFile(f, "ordinary-publication-"+kind); err != nil {
		return err
	}
	if err = boundary("synced"); err != nil {
		return err
	}
	var held, named unix.Stat_t
	if unix.Fstat(int(f.Fd()), &held) != nil || unix.Fstatat(root, stage, &named, unix.AT_SYMLINK_NOFOLLOW) != nil || held.Dev != named.Dev || held.Ino != named.Ino || held.Nlink != 1 {
		return ErrRecoveryRequired
	}
	if kind == "receipt" {
		if err := requirePayloadAbsent(root, id); err != nil {
			return err
		}
	}
	if err = namespaceOp("rename", "ordinary-publication-"+kind, func() error { return publishDirectory(root, stage, target) }); err != nil {
		return err
	}
	if err = boundary("renamed"); err != nil {
		return err
	}
	if err = syncDir(root, "ordinary-publication-root:"+kind); err != nil {
		return err
	}
	return boundary("directory-synced")
}

func ordinaryReceiptPrefix(old, want []byte) bool {
	marker := []byte(`"collected_at":"`)
	at := bytes.LastIndex(want, marker)
	if at < 0 {
		return false
	}
	at += len(marker)
	if len(old) <= at {
		return bytes.HasPrefix(want, old)
	}
	if !bytes.Equal(old[:at], want[:at]) {
		return false
	}
	suffix := old[at:]
	suffix = bytes.TrimSuffix(suffix, []byte(`"`))
	// A complete JSON record is never treated as partial scratch. A partial
	// timestamp can be discarded, but arbitrary trailing fields/bytes cannot.
	if len(suffix) > 35 || bytes.ContainsAny(suffix, "\"{}\\\n\r") {
		return false
	}
	for _, b := range suffix {
		if !(b >= '0' && b <= '9' || b == '-' || b == ':' || b == 'T' || b == 'Z' || b == '.' || b == '+') {
			return false
		}
	}
	return true
}
