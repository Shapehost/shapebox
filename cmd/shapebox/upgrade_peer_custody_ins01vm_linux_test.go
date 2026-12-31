//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"golang.org/x/sys/unix"
)

// An issued intent is published once. Reservation, the stopped-node
// measurement, and the final heartbeat each challenge that same pin
// on both sides of their protected read.
const ins01IntentRequests = 1 + 2*3

func ins01IntentDirectory() (*os.File, error) {
	if os.Geteuid() != 0 || os.Getenv("SB_INS01_ACTION") != ins01LaunchAction {
		return nil, errINS01Peer
	}
	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	parent, err := unix.Open(ins01Archive, flags, 0)
	if err != nil {
		return nil, errINS01Peer
	}
	defer unix.Close(parent)
	var st unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(parent, &st) != nil || st.Mode != unix.S_IFDIR|0700 || st.Uid != 0 || st.Gid != 0 ||
		unix.Fstatfs(parent, &fs) != nil || uint32(fs.Type) != unix.EXT4_SUPER_MAGIC ||
		unix.Mkdirat(parent, "intent", 0700) != nil || unix.Fsync(parent) != nil {
		return nil, errINS01Peer
	}
	fd, err := unix.Openat(parent, "intent", flags, 0)
	if err != nil {
		return nil, errINS01Peer
	}
	f := os.NewFile(uintptr(fd), ins01Archive+"/intent")
	var sub unix.Stat_t
	if unix.Fstat(fd, &sub) != nil || sub.Dev != st.Dev || sub.Uid != 0 || sub.Gid != 0 || sub.Mode != unix.S_IFDIR|0700 || f.Sync() != nil {
		f.Close()
		return nil, errINS01Peer
	}
	return f, nil
}

type ins01StoredIntent struct {
	Version            int
	Node, Plan, Digest string
}

func (s ins01PeerScope) intentRecord(raw []byte) bool {
	var p ins01StoredIntent
	if !s.valid() || len(raw) > 256 || json.Unmarshal(raw, &p) != nil || p.Version != 3 || p.Node != s.Node || p.Plan != s.Plan || !ins01ExpectedPin(p.Digest) {
		return false
	}
	b, err := json.Marshal(p)
	return err == nil && bytes.Equal(b, raw)
}

func (s ins01PeerScope) serveIntent(ctx context.Context, endpoint serviceinstall.UpgradeListener, dir *os.File) error {
	if ctx == nil || ctx.Err() != nil || dir == nil || !s.valid() || endpoint.Listener == nil {
		return errINS01Peer
	}
	for i := range ins01IntentRequests {
		if endpoint.ServeIntentPin(ctx, dir, s.Node, s.Plan, i == 0) != nil {
			return errINS01Peer
		}
	}
	name := s.Plan + ".intent.pin"
	names, err := dir.Readdirnames(-1)
	if err != nil || len(names) != 1 || names[0] != name {
		return errINS01Peer
	}
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return errINS01Peer
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var before, after unix.Stat_t
	if unix.Fstat(fd, &before) != nil || before.Mode != unix.S_IFREG|0600 || before.Uid != uint32(os.Geteuid()) || before.Gid != uint32(os.Getegid()) || before.Nlink != 1 || before.Size <= 0 || before.Size > 256 {
		return errINS01Peer
	}
	raw, err := io.ReadAll(io.LimitReader(f, 257))
	if err != nil || int64(len(raw)) != before.Size || !s.intentRecord(raw) || f.Sync() != nil || dir.Sync() != nil ||
		unix.Fstatat(int(dir.Fd()), name, &after, unix.AT_SYMLINK_NOFOLLOW) != nil || before.Dev != after.Dev || before.Ino != after.Ino || before.Ctim != after.Ctim || ctx.Err() != nil {
		return errINS01Peer
	}
	return nil
}

// Start the separate custodian before the installed owner can issue keys.
func (l *ins01Link) coordinateOperator(ctx context.Context) error {
	var message ins01Initiate
	if l == nil || l.local == nil || l.local.public.Side != ins01Operator || l.peer == nil || l.issued.Load() ||
		ctx == nil || ctx.Err() != nil || l.channel == nil || ins01Receive(l.channel, &message) != nil || !message.Scope.valid() {
		return ins01SessionRefusal(127)
	}
	step, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	dir, err := ins01IntentDirectory()
	if err != nil {
		return ins01SessionRefusal(127)
	}
	defer dir.Close()
	listener, err := ins01Listen(step, ins01Intent)
	if err != nil {
		return ins01SessionRefusal(127)
	}
	defer listener.Close()
	if listener.Addr().String() != ins01Intent.address() {
		return ins01SessionRefusal(127)
	}
	endpoint := serviceinstall.UpgradeListener{Listener: listener, Identity: l.local.ids[ins01Intent], Roots: l.peer.roots(), Peer: l.peer.pins[ins01Intent]}
	done := make(chan error, 1)
	go func() {
		err := message.Scope.serveIntent(step, endpoint, dir)
		if err != nil {
			cancel()
		}
		done <- err
	}()
	err = l.exchange(step, func() error {
		if ins01Send(l.channel, ins01IntentReady{message.Scope}) != nil {
			return errINS01Peer
		}
		bundle, err := l.receiveChild(step)
		if err != nil {
			return errINS01Peer
		}
		return l.reviewOperator(step, message.Scope, bundle)
	})
	if err != nil || step.Err() != nil {
		cancel()
		<-done
		return ins01SessionRefusal(128)
	}
	if <-done != nil || step.Err() != nil {
		return ins01SessionRefusal(127)
	}
	return nil
}

func (l *ins01Link) reviewOperator(ctx context.Context, scope ins01PeerScope, bundle serviceinstall.INS01ChildChannels) error {
	var offer ins01CoordinateOffer
	c := l.channel
	if ins01Receive(c, &offer) != nil || !offer.valid(time.Now()) {
		return errINS01Peer
	}
	step, stop := context.WithDeadline(ctx, offer.ReviewUntil)
	defer stop()
	doc, err := scope.review(bundle, offer.Registration)
	if err != nil {
		return errINS01Peer
	}
	return l.acceptReview(ctx, step, bundle, offer, doc)
}

func (l *ins01Link) armedReview(ctx, step context.Context, offer ins01CoordinateOffer, digest string,
	run func(context.Context, string) error) error {
	c := l.channel
	var ack ins01CoordinateArmed
	if run == nil || step.Err() != nil || c.SetDeadline(offer.ReviewUntil) != nil ||
		ins01Send(c, ins01CoordinateAccepted{digest}) != nil || ins01Receive(c, &ack) != nil || ack.Armed != digest || step.Err() != nil {
		return errINS01Peer
	}
	live, cancel := context.WithDeadline(ctx, offer.ObserveUntil)
	defer cancel()
	if c.SetDeadline(offer.ObserveUntil) != nil || run(live, digest) != nil || live.Err() != nil ||
		ins01Send(c, ins01CoordinateConfirmed{digest}) != nil {
		return errINS01Peer
	}
	return nil
}
