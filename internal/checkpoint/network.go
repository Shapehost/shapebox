package checkpoint

import "github.com/shapehost/shapebox/internal/networkprofile"

// NetworkSnapshot binds guest RAM-owned rebind state to an immutable snapshot.
// RebindSequence is independent of machine generation; a cold guest starts at 0.
type NetworkSnapshot struct {
	AgentEpoch     string                       `json:"agent_epoch"`
	RebindSequence uint64                       `json:"rebind_sequence"`
	Config         networkprofile.NetworkConfig `json:"config"`
	IfIndex        int                          `json:"ifindex"`
}

func (n *NetworkSnapshot) ValidFor(mode string) bool {
	if mode == "isolated_no_nic" {
		return n == nil
	}
	return mode == "restricted_ipv4_egress" && n != nil && identifier.MatchString(n.AgentEpoch) && n.RebindSequence < 1024 && n.Config.Valid() && n.IfIndex > 0
}
func (n *NetworkSnapshot) Equal(other *NetworkSnapshot) bool {
	if n == nil || other == nil {
		return n == nil && other == nil
	}
	return *n == *other
}

// Equal compares canonical content, including optional network state by value.
func (m Manifest) Equal(other Manifest) bool {
	return m.Valid() && other.Valid() && m.SHA256() == other.SHA256()
}
