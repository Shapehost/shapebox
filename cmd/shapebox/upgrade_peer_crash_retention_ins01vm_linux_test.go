//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && ins01crash && !ins01rollback && !ins01fleet

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"io"
	"os"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// Both supervisors keep their original, separately provisioned custodian
// identities after the installer exits. No child key is needed for retention.
func (l *ins01Link) crashCustodian(ctx context.Context, r upgradegrant.RollbackHeartbeatRegistration, side string) bool {
	if ctx == nil || ctx.Err() != nil || l == nil || l.local == nil || l.peer == nil || l.channel == nil ||
		l.local.root == nil || l.peer.root == nil || !l.issued.Load() || !ins01PrivatePair(l.channel, side) ||
		l.local.public.Side != side || l.local.public.Pair != ins01EligibleReview || !r.Valid() ||
		time.Now().Before(r.RollbackIntent) || !time.Now().Before(r.Expires) ||
		os.Getenv("SB_INS01_ACTION") != ins01LaunchAction || os.Getenv("SB_INS01_PAIR_SHA256") != ins01EligibleReview ||
		os.Getuid() != 0 || os.Geteuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 {
		return false
	}
	end, ok := ctx.Deadline()
	state := l.channel.ConnectionState()
	remote, err := l.local.verify(l.public, ins01Digest(l.peer.root.Raw))
	id := l.local.ids[ins01Custodian]
	return ok && time.Now().Before(end) && err == nil && remote.pins == l.peer.pins &&
		state.HandshakeComplete && !state.DidResume && state.Version == tls.VersionTLS13 &&
		state.NegotiatedProtocol == "shapebox-ins01-"+ins01Setup.name()+"/v1" && len(state.PeerCertificates) == 1 &&
		sha256.Sum256(state.PeerCertificates[0].Raw) == remote.pins[ins01Setup] &&
		len(id.Certificate) == 1 && bytes.Equal(id.Certificate[0], l.local.public.Leaves[ins01Custodian]) &&
		r.Certificate != sha256.Sum256(id.Certificate[0]) && r.Certificate != remote.pins[ins01Custodian]
}

func ins01CrashDirStamp(dir *os.File) (unix.Stat_t, bool) {
	var held, named unix.Stat_t
	fd := int(dir.Fd())
	if unix.Fstat(fd, &held) != nil || held.Mode != unix.S_IFDIR|0700 || held.Uid != 0 || held.Gid != 0 ||
		held.Ino == 0 || held.Nlink == 0 {
		return held, false
	}
	check, err := unix.Openat2(unix.AT_FDCWD, dir.Name(), &unix.OpenHow{
		Flags: unix.O_DIRECTORY | unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return held, false
	}
	err = unix.Fstat(check, &named)
	return held, unix.Close(check) == nil && err == nil && named.Dev == held.Dev && named.Ino == held.Ino && named.Ctim == held.Ctim
}

func ins01CrashDirectory(installed bool) (*os.File, error) {
	parent, leaf := ins01Archive, "confirmation"
	if installed {
		parent, leaf = "/root/ins01vm", "launch-confirmation-pins"
	}
	const flags = unix.O_DIRECTORY | unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := unix.Openat2(unix.AT_FDCWD, parent, &unix.OpenHow{Flags: flags, Resolve: unix.RESOLVE_NO_SYMLINKS})
	if err != nil {
		return nil, errINS01Peer
	}
	root := os.NewFile(uintptr(fd), parent)
	defer root.Close()
	before, ok := ins01CrashDirStamp(root)
	var fs unix.Statfs_t
	if !ok || unix.Fstatfs(fd, &fs) != nil || uint32(fs.Type) != unix.EXT4_SUPER_MAGIC ||
		unix.Mkdirat(fd, leaf, 0700) != nil || root.Sync() != nil {
		return nil, errINS01Peer
	}
	sub, err := unix.Openat2(fd, leaf, &unix.OpenHow{
		Flags: flags, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return nil, errINS01Peer
	}
	dir := os.NewFile(uintptr(sub), parent+"/"+leaf)
	child, valid := ins01CrashDirStamp(dir)
	after, ok := ins01CrashDirStamp(root)
	names, err := dir.Readdirnames(-1)
	if !valid || !ok || before.Dev != after.Dev || before.Ino != after.Ino || child.Dev != before.Dev ||
		child.Ino == before.Ino || err != nil || len(names) != 0 || dir.Sync() != nil || root.Sync() != nil {
		dir.Close()
		return nil, errINS01Peer
	}
	return dir, nil
}

// Prepare before registration. The caller retains the observation context
// and the archive descriptor through the one authenticated confirmation.
func (l *ins01Link) prepareCrashRetention(ctx context.Context, r upgradegrant.RollbackHeartbeatRegistration) (
	func(context.Context, upgradegrant.RollbackHeartbeatConfirmation) error, func() error, error) {
	if !l.crashCustodian(ctx, r, ins01Operator) || os.Getenv("SB_INS01_OPERATOR") != "isolated-v1" {
		return nil, nil, errINS01Peer
	}
	role := ins01Custodian
	ep := serviceinstall.UpgradeEndpoint{Address: role.address(), ServerName: role.name(),
		Identity: l.local.ids[role], Roots: l.peer.roots(), Peer: l.peer.pins[role]}
	if ep.Prepare(map[[32]byte]bool{r.Certificate: true}) != nil {
		return nil, nil, errINS01Peer
	}
	dir, err := ins01CrashDirectory(false)
	if err != nil {
		return nil, nil, errINS01Peer
	}
	client := serviceinstall.OperatorPinClient{Node: r.Node, Plan: r.Binding.PlanSHA256, Open: ep.OpenCustody}
	retain, err := client.PrepareRetention(ctx, dir, r)
	if err != nil {
		dir.Close()
		return nil, nil, errINS01Peer
	}
	return func(step context.Context, c upgradegrant.RollbackHeartbeatConfirmation) error {
		if _, ok := ins01CrashDirStamp(dir); !ok || retain(step, c) != nil {
			return errINS01Peer
		}
		if _, ok := ins01CrashDirStamp(dir); !ok || ctx.Err() != nil || step.Err() != nil {
			return errINS01Peer
		}
		return nil
	}, dir.Close, nil
}

// Check the exact canonical version-one pin independently of the remote
// publication and bind every later read to the same entry and directory.
type ins01CrashPin struct {
	inode             uint64
	directory, change unix.Timespec
}

func ins01CheckCrashPin(dir *os.File, plan string, expected []byte) (ins01CrashPin, bool) {
	var zero ins01CrashPin
	parent, ok := ins01CrashDirStamp(dir)
	if !ok || len(expected) > 256 {
		return zero, false
	}
	name := plan + ".pin"
	var listed unix.Stat_t
	if unix.Fstatat(int(dir.Fd()), name, &listed, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		listed.Mode != unix.S_IFREG|0600 || listed.Uid != 0 || listed.Gid != 0 || listed.Nlink != 1 ||
		listed.Size != int64(len(expected)) || listed.Dev != parent.Dev || listed.Ino == 0 {
		return zero, false
	}
	fd, err := unix.Openat2(int(dir.Fd()), name, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC | unix.O_NOCTTY,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return zero, false
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var before, after unix.Stat_t
	if unix.Fstat(fd, &before) != nil || before.Dev != listed.Dev || before.Ino != listed.Ino || before.Ctim != listed.Ctim {
		return zero, false
	}
	raw, err := io.ReadAll(io.LimitReader(f, 257))
	if err != nil || !bytes.Equal(raw, expected) || f.Sync() != nil || dir.Sync() != nil ||
		unix.Fstatat(int(dir.Fd()), name, &after, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		before.Dev != after.Dev || before.Ino != after.Ino || before.Ctim != after.Ctim {
		return zero, false
	}
	end, ok := ins01CrashDirStamp(dir)
	return ins01CrashPin{before.Ino, parent.Ctim, before.Ctim}, ok && end.Ctim == parent.Ctim
}

// Bind before the operator arms registration. Begin accepting requests
// only after the supervisor has the confirmation for the observed restart.
func (l *ins01Link) openCrashRetention(ctx context.Context, r upgradegrant.RollbackHeartbeatRegistration) (
	func(context.Context, upgradegrant.RollbackHeartbeatConfirmation) error, func() error, error) {
	if !l.crashCustodian(ctx, r, ins01Installed) || os.Getenv("SB_INS01_COORDINATOR") != "isolated-v1" {
		return nil, nil, errINS01Peer
	}
	dir, err := ins01CrashDirectory(true)
	if err != nil {
		return nil, nil, errINS01Peer
	}
	role := ins01Custodian
	socket, err := ins01Listen(ctx, role)
	if err != nil {
		dir.Close()
		return nil, nil, errINS01Peer
	}
	closeAll := func() error {
		err := socket.Close()
		if dir.Close() != nil || err != nil {
			return errINS01Peer
		}
		return nil
	}
	initial, ok := ins01CrashDirStamp(dir)
	if !ok || socket.Addr().String() != role.address() || ctx.Err() != nil {
		closeAll()
		return nil, nil, errINS01Peer
	}
	ep := serviceinstall.UpgradeListener{Listener: socket, Identity: l.local.ids[role], Roots: l.peer.roots(), Peer: l.peer.pins[role]}
	until, _ := ctx.Deadline()
	if until.After(r.Expires) {
		until = r.Expires
	}
	var used atomic.Bool
	return func(step context.Context, c upgradegrant.RollbackHeartbeatConfirmation) error {
		if !used.CompareAndSwap(false, true) || step == nil || step.Err() != nil || ctx.Err() != nil ||
			!c.Matches(r, c.Invocation) || c.AcceptedAt.After(time.Now()) || !time.Now().Before(until) {
			return errINS01Peer
		}
		live, cancel := context.WithDeadline(step, until)
		defer cancel()
		stop := context.AfterFunc(ctx, cancel)
		defer stop()
		archive, valid := c.OperatorArchive()
		plan := r.Binding.PlanSHA256
		expected, err := json.Marshal(ins01StoredIntent{Version: 1, Node: r.Node, Plan: plan, Digest: ins01Digest(archive)})
		if st, ok := ins01CrashDirStamp(dir); !ok || st.Ctim != initial.Ctim || !valid || err != nil {
			return errINS01Peer
		}
		var placed ins01CrashPin
		for i := range 3 {
			if ep.ServePin(live, dir, r.Node, plan, i == 0) != nil {
				return errINS01Peer
			}
			if i == 0 {
				if _, err := dir.Seek(0, io.SeekStart); err != nil {
					return errINS01Peer
				}
				names, err := dir.Readdirnames(-1)
				if err != nil || len(names) != 1 || names[0] != plan+".pin" {
					return errINS01Peer
				}
			}
			got, ok := ins01CheckCrashPin(dir, plan, expected)
			if !ok || i != 0 && got != placed || live.Err() != nil || ctx.Err() != nil {
				return errINS01Peer
			}
			placed = got
		}
		return nil
	}, closeAll, nil
}
