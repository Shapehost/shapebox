package networkprofile

import (
	"fmt"
	"net"
)

// NetworkConfig describes only the fixed eth0 pool profile. DNS and IPv6 policy
// cannot be selected by a caller. GatewayMAC is observed by the trusted host.
type NetworkConfig struct {
	Slot       int    `json:"slot"`
	GuestCIDR  string `json:"guest_cidr"`
	Gateway    string `json:"gateway"`
	MAC        string `json:"mac"`
	GatewayMAC string `json:"gateway_mac"`
}

func (c NetworkConfig) Valid() bool {
	m, e := net.ParseMAC(c.GatewayMAC)
	return c.Slot >= 1 && c.Slot <= 32 && c.GuestCIDR == fmt.Sprintf("10.252.0.%d/30", c.Slot*4+2) && c.Gateway == fmt.Sprintf("10.252.0.%d", c.Slot*4+1) && c.MAC == fmt.Sprintf("06:00:fc:00:%02x:02", c.Slot) && e == nil && len(m) == 6 && m.String() == c.GatewayMAC && m[0]&1 == 0 && c.GatewayMAC != "00:00:00:00:00:00" && c.GatewayMAC != c.MAC
}
