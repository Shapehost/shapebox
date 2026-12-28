package machines

import (
	"bytes"
	"encoding/json"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// UpgradeObservationLimit bounds one complete supervisor packet, including
// the resolved rollback journal. Never accept a truncated prefix.
const UpgradeObservationLimit = 512 << 10

// UpgradeObservation is for a trusted supervisor's private inherited
// connection only. A packet carries no administrator credentials and
// cannot establish the sender's authority or continuity of observation.
type UpgradeObservation struct {
	Actor, LoginEvent string                   `json:"-"`
	ObserveUntil      time.Time                `json:"-"`
	Evidence          UpgradeHeartbeatEvidence `json:"-"`
}

// The service's ordinary JSON decoders must never populate the independent
// evidence. Only the private packet codec projects these fields.
type upgradeObservationPacket struct {
	Version                   int
	Actor, LoginEvent         string
	ObserveUntil, ReviewUntil time.Time
	Head                      UpgradeIssuerHead
	Forward                   *upgradegrant.HeartbeatRegistration `json:",omitempty"`
	Rollback                  *UpgradeRollbackEvidence            `json:",omitempty"`
}

// MarshalPacket preserves the absolute deadlines and uses UTC throughout.
func (o UpgradeObservation) MarshalPacket() ([]byte, error) {
	if !commandID.MatchString(o.Actor) || !commandID.MatchString(o.LoginEvent) {
		return nil, ErrInvalid
	}
	until := o.ObserveUntil.UTC()
	e, err := o.Evidence.validatedObservation(time.Now().UTC(), until)
	if err != nil {
		return nil, ErrInvalid
	}
	raw, err := json.Marshal(upgradeObservationPacket{
		Version: 1, Actor: o.Actor, LoginEvent: o.LoginEvent,
		ObserveUntil: until, ReviewUntil: e.ReviewUntil, Head: e.Head,
		Forward: e.Forward, Rollback: e.Rollback,
	})
	if err != nil || len(raw) > UpgradeObservationLimit {
		return nil, ErrInvalid
	}
	return raw, nil
}

// ParseUpgradeObservation accepts exactly one canonical packet. The caller
// must bind its lifetime to the original connection and pair the reviewed
// login through ReviewUpgradeHeartbeatLogin before offering the review.
func ParseUpgradeObservation(raw []byte) (UpgradeObservation, error) {
	var zero UpgradeObservation
	var p upgradeObservationPacket
	if len(raw) == 0 || len(raw) > UpgradeObservationLimit || json.Unmarshal(raw, &p) != nil || p.Version != 1 {
		return zero, ErrInvalid
	}
	o := UpgradeObservation{
		Actor: p.Actor, LoginEvent: p.LoginEvent, ObserveUntil: p.ObserveUntil,
		Evidence: UpgradeHeartbeatEvidence{
			Head: p.Head, ReviewUntil: p.ReviewUntil, Forward: p.Forward, Rollback: p.Rollback,
		},
	}
	canonical, err := o.MarshalPacket()
	if err != nil || !bytes.Equal(raw, canonical) {
		return zero, ErrInvalid
	}
	return o, nil
}
