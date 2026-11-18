package runtimeprofile

// NetworkLimits bounds one guest's restricted network. A zero field selects the
// safe default for that field; a non-zero field must lie within its bounds.
// There is no way to disable a limit: the largest accepted value is still a
// finite per-guest ceiling. The values are part of the immutable shape identity
// (Shape.SHA256), so changing them is a new runtime profile, not an edit.
//
// Rates are policed by the per-guest nftables table inside the VM network
// namespace (see internal/hostruntime/network_policy.go). Bandwidth is in
// kilobits per second (1 kbit = 1000 bits).
type NetworkLimits struct {
	EgressKbps              int64 `json:"egress_kbps,omitzero"`
	IngressKbps             int64 `json:"ingress_kbps,omitzero"`
	EgressPacketsPerSecond  int64 `json:"egress_packets_per_second,omitzero"`
	NewConnectionsPerSecond int64 `json:"new_connections_per_second,omitzero"`
	MaxConnections          int64 `json:"max_connections,omitzero"`
}

// Bounds and defaults. Bandwidth floors keep the token bucket (one second of
// rate) above a 64 KiB GSO/GRO segment, so a valid limit can never wedge TCP.
const (
	MinBandwidthKbps     = 1_000
	MaxBandwidthKbps     = 10_000_000
	MinPacketsPerSecond  = 100
	MaxPacketsPerSecond  = 1_000_000
	MinNewConnections    = 1
	MaxNewConnections    = 10_000
	MinMaxConnections    = 16
	MaxMaxConnections    = 65_536
	DefaultEgressKbps    = 50_000
	DefaultIngressKbps   = 100_000
	DefaultEgressPackets = 20_000
	DefaultNewConnRate   = 100
	DefaultMaxConns      = 1_024
)

func DefaultNetworkLimits() NetworkLimits {
	return NetworkLimits{EgressKbps: DefaultEgressKbps, IngressKbps: DefaultIngressKbps, EgressPacketsPerSecond: DefaultEgressPackets, NewConnectionsPerSecond: DefaultNewConnRate, MaxConnections: DefaultMaxConns}
}

func within(v, lo, hi int64) bool { return v == 0 || (v >= lo && v <= hi) }

// Valid accepts zero (default) or in-bounds values for every field.
func (l NetworkLimits) Valid() bool {
	return within(l.EgressKbps, MinBandwidthKbps, MaxBandwidthKbps) && within(l.IngressKbps, MinBandwidthKbps, MaxBandwidthKbps) && within(l.EgressPacketsPerSecond, MinPacketsPerSecond, MaxPacketsPerSecond) && within(l.NewConnectionsPerSecond, MinNewConnections, MaxNewConnections) && within(l.MaxConnections, MinMaxConnections, MaxMaxConnections)
}

// Complete reports whether every field is set and in bounds, as required for
// an applied (effective) limit set.
func (l NetworkLimits) Complete() bool {
	return l.Valid() && l.EgressKbps != 0 && l.IngressKbps != 0 && l.EgressPacketsPerSecond != 0 && l.NewConnectionsPerSecond != 0 && l.MaxConnections != 0
}

// Effective fills defaults for unset fields. It returns the zero value for an
// invalid input so callers fail closed on Complete.
func (l NetworkLimits) Effective() NetworkLimits {
	if !l.Valid() {
		return NetworkLimits{}
	}
	d := DefaultNetworkLimits()
	pick := func(v, def int64) int64 {
		if v == 0 {
			return def
		}
		return v
	}
	return NetworkLimits{EgressKbps: pick(l.EgressKbps, d.EgressKbps), IngressKbps: pick(l.IngressKbps, d.IngressKbps), EgressPacketsPerSecond: pick(l.EgressPacketsPerSecond, d.EgressPacketsPerSecond), NewConnectionsPerSecond: pick(l.NewConnectionsPerSecond, d.NewConnectionsPerSecond), MaxConnections: pick(l.MaxConnections, d.MaxConnections)}
}

// EgressBytesPerSecond and IngressBytesPerSecond convert kbit/s to the byte
// rate nftables polices.
func (l NetworkLimits) EgressBytesPerSecond() int64  { return l.EgressKbps * 125 }
func (l NetworkLimits) IngressBytesPerSecond() int64 { return l.IngressKbps * 125 }

// PacketBurst and NewConnectionBurst are the derived token-bucket depths.
func (l NetworkLimits) PacketBurst() int64 { return max(l.EgressPacketsPerSecond/4, 16) }
func (l NetworkLimits) NewConnectionBurst() int64 {
	return max(l.NewConnectionsPerSecond*2, 10)
}
