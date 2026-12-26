package upgradegrant

import "time"

// HeartbeatAttempt contains installer pins only. The local service invocation
// is independently checked against the publication on the installed host.
type HeartbeatAttempt struct {
	Node        string
	Certificate [32]byte
	Expires     time.Time
	Sequence    int64
	Generation  string
	Pending     Pending
}

func (a HeartbeatAttempt) Valid() bool {
	return heartbeatID.MatchString(a.Node) && a.Certificate != [32]byte{} &&
		!a.Expires.IsZero() && a.Expires.Nanosecond() == 0 && a.Sequence > 0 &&
		receiptDigest.MatchString(a.Generation) && a.Pending.Valid()
}

// HeartbeatConfirmation must come from an authenticated control plane.
// Matching the values alone cannot authenticate its source.
type HeartbeatConfirmation struct {
	Attempt    HeartbeatAttempt
	AcceptedAt time.Time
}

func (c HeartbeatConfirmation) Matches(a HeartbeatAttempt) bool {
	b := c.Attempt
	return a.Valid() && !c.AcceptedAt.IsZero() && c.AcceptedAt.Before(a.Expires) &&
		b.Node == a.Node && b.Certificate == a.Certificate && b.Expires.Equal(a.Expires) &&
		b.Sequence == a.Sequence && b.Generation == a.Generation && b.Pending == a.Pending
}

// HeartbeatRegistration binds startup to the original reviewed intent.
// The signed authorization names the source generation. The expected
// heartbeat instead carries the generation observed after restart.
// These values alone do not authenticate the installer or its journal.
type HeartbeatRegistration struct {
	HeartbeatAttempt
	Intent                                         time.Time
	SourceGeneration, TargetManifest, TargetHelper string
}

func (r HeartbeatRegistration) Valid() bool {
	return r.HeartbeatAttempt.Valid() && !r.Intent.IsZero() && r.Intent.Before(r.Expires) &&
		receiptDigest.MatchString(r.SourceGeneration) && receiptDigest.MatchString(r.TargetManifest) &&
		receiptDigest.MatchString(r.TargetHelper)
}
