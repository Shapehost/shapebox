package enrollment

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/binary"
	"encoding/json"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

const (
	waitingRollback   byte = 3
	committedRollback byte = 4
)

// The agent never receives the registration or the rollback journal.
// Commit to the reviewed registration first, then to the actual POST.
// Only a consumer holding the original pins and independently observed
// invocation can match the resulting digest.
func rollbackSlot(deadline, baseline int64, r upgradegrant.RollbackHeartbeatRegistration) []byte {
	r.Intent, r.RollbackIntent, r.Expires = r.Intent.UTC(), r.RollbackIntent.UTC(), r.Expires.UTC()
	raw, err := json.Marshal(r)
	if err != nil {
		return nil
	}
	b := make([]byte, slotSize)
	b[0] = waitingRollback
	binary.BigEndian.PutUint64(b[1:], uint64(deadline))
	binary.BigEndian.PutUint64(b[9:], uint64(baseline))
	h := sha256.New()
	h.Write([]byte("shapebox/rollback-registration/v1\x00"))
	h.Write(b[:17])
	h.Write(raw)
	return h.Sum(b[:17])
}

func rollbackAccepted(armed []byte, a heartbeatTarget, invocation string) []byte {
	h := sha256.New()
	h.Write([]byte("shapebox/rollback-accepted/v1\x00"))
	h.Write(armed)
	h.Write([]byte(a.Node))
	h.Write(a.Certificate[:])
	h.Write(binary.BigEndian.AppendUint64(nil, uint64(a.Expires.Unix())))
	h.Write(binary.BigEndian.AppendUint64(nil, uint64(a.Sequence)))
	h.Write([]byte(a.Generation))
	h.Write([]byte(invocation))
	header := append([]byte{committedRollback}, armed[1:17]...)
	return h.Sum(header)
}

func confirmRollbackPost(slot []byte, previous int64, fingerprint []byte, leaf *x509.Certificate, n Node, raw []byte, generation string) []byte {
	if len(raw) > 16<<10 || len(fingerprint) != 32 || leaf == nil || n.LastHeartbeat == nil || n.LastHeartbeat.UnixMicro() >= int64(binary.BigEndian.Uint64(slot[1:])) || previous != int64(binary.BigEndian.Uint64(slot[9:])) {
		return nil
	}
	g, id, ok := upgradegrant.ParseRollbackCapabilities(raw)
	stored, echo, valid := upgradegrant.ParseRollbackCapabilities(n.Capabilities)
	if !ok || !valid || g != generation || stored != g || id != echo {
		return nil
	}
	cert, err := x509.ParseCertificate(leaf.Raw)
	if err != nil || !cert.NotAfter.Equal(n.ExpiresAt) {
		return nil
	}
	return rollbackAccepted(slot, heartbeatTarget{n.ID, [32]byte(fingerprint), cert.NotAfter, n.Sequence, g}, id)
}

// PrepareRollbackHeartbeat is internal to the trusted operator coordinator.
// authorize must lock current administrator authority at registration and on every poll. review authenticates
// the exact rollback intent, issuer history and restored generation under
// the node lock. Neither function may be selected by the reporting node.
func (s *Store) PrepareRollbackHeartbeat(ctx context.Context, r upgradegrant.RollbackHeartbeatRegistration, record HeartbeatCommit, authorize, review func(context.Context, *sql.Tx) error) (func(context.Context, string) (upgradegrant.RollbackHeartbeatConfirmation, error), error) {
	if ctx == nil || !r.Valid() || record == nil || authorize == nil || review == nil {
		return nil, ErrInvalid
	}
	a := heartbeatTarget{r.Node, r.Certificate, r.Expires, r.Sequence, r.Generation}
	wait, err := s.armHeartbeat(ctx, a, record, authorize, review, func(deadline, baseline int64) []byte { return rollbackSlot(deadline, baseline, r) })
	if err != nil {
		return nil, err
	}
	return func(step context.Context, invocation string) (upgradegrant.RollbackHeartbeatConfirmation, error) {
		var zero upgradegrant.RollbackHeartbeatConfirmation
		at, err := wait(step, func(armed []byte) []byte { return rollbackAccepted(armed, a, invocation) }, func(raw []byte) (string, bool) {
			g, id, ok := upgradegrant.ParseRollbackCapabilities(raw)
			return invocation, ok && g == r.Generation && id == invocation
		})
		if err != nil {
			return zero, err
		}
		c := upgradegrant.RollbackHeartbeatConfirmation{Registration: r, Invocation: invocation, AcceptedAt: at}
		if !c.Matches(r, invocation) {
			return zero, ErrConflict
		}
		return c, nil
	}, nil
}
