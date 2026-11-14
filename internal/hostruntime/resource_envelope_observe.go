package hostruntime

import (
	"context"
	"errors"
	"reflect"
)

// Observation identities fence a read; they deliberately never enter generation JSON.
type resourceProcessIdentity struct {
	PID                               int
	Start                             string
	ExecutableDevice, ExecutableInode uint64
}
type resourceRead struct {
	Node             resourceProcessIdentity
	CgroupIdentities [][2]uint64
	Cgroups          []ResourceCgroup
	HostTotal        uint64
}

func checkedResourceEnvelope(ctx context.Context, c resourceEnvelopeConfig, helperSHA string, read func(context.Context) (resourceRead, error)) (*ResourceEnvelope, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	before, e := read(ctx)
	if e != nil {
		return nil, e
	}
	after, e := read(ctx)
	if e != nil {
		return nil, e
	}
	if !reflect.DeepEqual(before, after) {
		return nil, errors.New("resource observation changed during read")
	}
	r := &ResourceEnvelope{Version: 1, Policy: c.policy, HostTotalBytes: after.HostTotal, Fleet: c.fleet, QualificationReserve: c.qualification, NodeExecutableSHA256: helperSHA, Cgroups: after.Cgroups}
	if !r.Valid() {
		return nil, errors.New("invalid effective resource envelope")
	}
	return r, ctx.Err()
}
func resourceQualificationAllowed(ctx context.Context) bool {
	c, ok := ctx.Value(resourceEnvelopeKey{}).(resourceEnvelopeConfig)
	return !ok || c.qualification != nil
}
