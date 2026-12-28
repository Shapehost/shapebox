package hostruntime

import (
	"bytes"
	"encoding/json"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
)

const damageInspectionGrantMaxBytes = 4 << 10

// DamageInspectionMaxBytes includes the fence, 64 independently bounded
// observations, the grant and 4 KiB for metadata and framing. A transport
// must enforce this limit before buffering the body.
const DamageInspectionMaxBytes = CheckpointDamageFenceMaxBytes + 64*CheckpointPrelaunchMaxBytes + damageInspectionGrantMaxBytes + (4 << 10)

type damageInspectionDelivery struct {
	Version   int                     `json:"version"`
	Fence     json.RawMessage         `json:"fence"`
	History   json.RawMessage         `json:"history"`
	Policy    checkpoint.DamagePolicy `json:"policy"`
	Challenge string                  `json:"challenge"`
	IssuedAt  time.Time               `json:"issued_at"`
	ExpiresAt time.Time               `json:"expires_at"`
	Grant     json.RawMessage         `json:"grant"`
}

// EncodeDamageInspection frames one read-only request. Matching a command
// digest does not authenticate the grant. The helper must verify it against
// independently trusted identity, time and its own outstanding challenge.
func EncodeDamageInspection(c CheckpointDamageInspection, g executiongrant.Grant) ([]byte, error) {
	hash := c.SHA256()
	if hash == "" || g.Payload.Scope != executiongrant.CheckpointDamageEvidenceScope ||
		g.Payload.OperationID != c.Fence.Command.OperationID || g.Payload.CommandSHA256 != hash || g.Signature == "" {
		return nil, ErrInvalid
	}
	grant, err := json.Marshal(g)
	if err != nil || len(grant) > damageInspectionGrantMaxBytes {
		return nil, ErrInvalid
	}
	// SHA256 above checks both the fence and each observation's size.
	fence, err := json.Marshal(c.Fence)
	if err != nil {
		return nil, ErrInvalid
	}
	history, err := json.Marshal(c.History)
	if err != nil {
		return nil, ErrInvalid
	}
	raw, err := json.Marshal(damageInspectionDelivery{
		Version: 1, Fence: fence, History: history, Policy: c.Policy,
		Challenge: c.Challenge, IssuedAt: c.IssuedAt, ExpiresAt: c.ExpiresAt, Grant: grant,
	})
	if err != nil || len(raw) > DamageInspectionMaxBytes {
		return nil, ErrInvalid
	}
	return raw, nil
}

func decodeDamageInspection(raw []byte) (CheckpointDamageInspection, executiongrant.Grant, error) {
	var zero CheckpointDamageInspection
	var empty executiongrant.Grant
	var wire damageInspectionDelivery
	if len(raw) == 0 || len(raw) > DamageInspectionMaxBytes || json.Unmarshal(raw, &wire) != nil ||
		wire.Version != 1 || len(wire.Fence) > CheckpointDamageFenceMaxBytes || len(wire.Grant) > damageInspectionGrantMaxBytes {
		return zero, empty, ErrInvalid
	}
	c := CheckpointDamageInspection{
		Policy: wire.Policy, Challenge: wire.Challenge, IssuedAt: wire.IssuedAt, ExpiresAt: wire.ExpiresAt,
	}
	var g executiongrant.Grant
	if json.Unmarshal(wire.Fence, &c.Fence) != nil || json.Unmarshal(wire.Grant, &g) != nil {
		return zero, empty, ErrInvalid
	}
	// Even a bounded body can contain millions of tiny array elements.
	// Count before decoding each observation and check its own byte limit
	// before allocating its nested fields.
	d := json.NewDecoder(bytes.NewReader(wire.History))
	if token, err := d.Token(); err != nil || token != json.Delim('[') {
		return zero, empty, ErrInvalid
	}
	var item json.RawMessage
	for d.More() {
		var o CheckpointDamageObservation
		if len(c.History) >= 64 || d.Decode(&item) != nil || len(item) > CheckpointPrelaunchMaxBytes || json.Unmarshal(item, &o) != nil {
			return zero, empty, ErrInvalid
		}
		c.History = append(c.History, o)
	}
	if token, err := d.Token(); err != nil || token != json.Delim(']') {
		return zero, empty, ErrInvalid
	}
	// Re-encode from typed fields only. This also rejects duplicate or
	// unknown keys at any depth, noncanonical times and trailing whitespace.
	canonical, err := EncodeDamageInspection(c, g)
	if err != nil || !bytes.Equal(raw, canonical) {
		return zero, empty, ErrInvalid
	}
	return c, g, nil
}
