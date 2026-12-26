package serviceinstall

import (
	"bytes"
	"context"
	"os"
	"time"

	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

const upgradeIdentityName = "identity.json"

type upgradeStartPins struct {
	node, serverURL, serverCAHash, nodeCAHash string
	nodeCA                                    []byte
	certificate                               [32]byte
	expires                                   time.Time
	pending                                   upgradegrant.Pending
}

// Normal heartbeat persistence changes the state directory's ctime and
// replaces the identity. The pending marker itself must survive startup.
type upgradeStartOrigin struct {
	node               string
	root, marker       upgradeJournalStamp
	stateDev, stateIno uint64
}

func startOrigin(node string, root upgradeJournalStamp, m *upgradeReportMarker) upgradeStartOrigin {
	return upgradeStartOrigin{node, root, m.fileStamp, m.stateStamp.Dev, m.stateStamp.Ino}
}

func (o upgradeStartOrigin) matches(root upgradeJournalStamp, m *upgradeReportMarker, node string) bool {
	return o == startOrigin(node, root, m)
}

func cleanUpgradeStart(state *os.File) bool {
	return upgradeAgentRecordAbsent(state, "revoked.json") && upgradeAgentRecordAbsent(state, nodeHealthAckName) && upgradeAgentRecordAbsent(state, nodeHealthAckName+".tmp")
}

// Observe the persisted sequence under the same exclusive lock as the
// agent. Never open a client here: that could initialize or rewrite state.
// The caller keeps service ownership and DATA locked after we drop the
// agent lock, including the interval before the controlled node start.
func captureUpgradeStart(ctx context.Context, data *os.File, pins upgradeStartPins, baseline func(context.Context) (nodeHealthBaseline, error)) (attempt nodeHealthAttempt, err error) {
	var zero nodeHealthAttempt
	if upgradeReviewExpired(ctx) || data == nil || baseline == nil || !pins.pending.Valid() || pins.certificate == [32]byte{} ||
		len(pins.nodeCA) > nodepki.MaxPEMBytes || hash(pins.nodeCA) != pins.nodeCAHash || !pins.expires.After(time.Now()) {
		return zero, ErrRecoveryRequired
	}
	root, err := lockedUpgradeDataStamp(data)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	marker, err := openUpgradeReportMarker(data)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer marker.close()
	pending, ok := upgradegrant.ParsePending(marker.raw)
	if !ok || pending != pins.pending {
		return zero, ErrRecoveryRequired
	}
	lock, err := pinUpgradeAgentLock(marker.state)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer func() {
		if lock.close() != nil || upgradeReviewExpired(ctx) {
			attempt, err = zero, ErrRecoveryRequired
		}
	}()
	identity, err := openUpgradeAgentRecord(data, upgradeIdentityName)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer identity.close()
	if identity.stateStamp != marker.stateStamp || !lock.matches(identity.state) || !cleanUpgradeStart(identity.state) {
		return zero, ErrRecoveryRequired
	}
	sequence, cert, expires, ok := nodeclient.ReviewUpgradeIdentity(identity.raw, pins.nodeCA, pins.node, pins.serverURL, pins.serverCAHash)
	if !ok || cert != pins.certificate || !expires.Equal(pins.expires) || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	b, err := baseline(ctx)
	if err != nil || b.from == 0 || b.plan != pending.Plan || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	current, err := openUpgradeAgentRecord(data, upgradeIdentityName)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer current.close()
	last, err := openUpgradeReportMarker(data)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer last.close()
	end, err := lockedUpgradeDataStamp(data)
	if err != nil || end != root || current.stateStamp != marker.stateStamp || last.stateStamp != marker.stateStamp ||
		current.fileStamp != identity.fileStamp || last.fileStamp != marker.fileStamp ||
		!bytes.Equal(identity.raw, current.raw) || !bytes.Equal(marker.raw, last.raw) || !cleanUpgradeStart(last.state) ||
		!lock.matches(last.state) || !expires.After(time.Now()) {
		return zero, ErrRecoveryRequired
	}
	return nodeHealthAttempt{b, sequence, startOrigin(pins.node, root, marker)}, nil
}

// Refuse a busy or unusable stopped agent before writing reopening intent.
// Retain the identity descriptor across publication. The later capture still
// takes the lock again and establishes the authoritative sequence.
func checkReopenIdentity(ctx context.Context, data *os.File, pins upgradeStartPins) (*upgradeReportMarker, error) {
	identity, lock, err := pinReopenIdentity(ctx, data, pins)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	if lock.close() != nil {
		identity.close()
		return nil, ErrRecoveryRequired
	}
	return identity, nil
}

// The admission writer retains both descriptors across publication. A
// subsequent observation must verify the same lock without reacquiring it.
func pinReopenIdentity(ctx context.Context, data *os.File, pins upgradeStartPins) (*upgradeReportMarker, *upgradeAgentLock, error) {
	if data == nil || upgradeReviewExpired(ctx) {
		return nil, nil, ErrRecoveryRequired
	}
	dirs := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp)}
	state, err := dirs.open(data, "service-agent", true)
	if err != nil {
		return nil, nil, ErrRecoveryRequired
	}
	defer state.Close()
	lock, err := pinUpgradeAgentLock(state)
	if err != nil {
		return nil, nil, ErrRecoveryRequired
	}
	identity, err := lockedReopenIdentity(ctx, data, pins, lock)
	if err != nil {
		lock.close()
		return nil, nil, ErrRecoveryRequired
	}
	return identity, lock, nil
}

func lockedReopenIdentity(ctx context.Context, data *os.File, pins upgradeStartPins, lock *upgradeAgentLock) (*upgradeReportMarker, error) {
	if upgradeReviewExpired(ctx) || data == nil || len(pins.nodeCA) > nodepki.MaxPEMBytes || hash(pins.nodeCA) != pins.nodeCAHash || !pins.expires.After(time.Now()) {
		return nil, ErrRecoveryRequired
	}
	identity, err := openUpgradeAgentRecord(data, upgradeIdentityName)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	_, cert, expires, ok := nodeclient.ReviewUpgradeIdentity(identity.raw, pins.nodeCA, pins.node, pins.serverURL, pins.serverCAHash)
	valid := ok && cert == pins.certificate && expires.Equal(pins.expires) && expires.After(time.Now()) && lock.matches(identity.state) && cleanUpgradeStart(identity.state) && upgradeAgentRecordAbsent(identity.state, upgradeReportMarkerName)
	if !valid || upgradeReviewExpired(ctx) {
		identity.close()
		return nil, ErrRecoveryRequired
	}
	return identity, nil
}
