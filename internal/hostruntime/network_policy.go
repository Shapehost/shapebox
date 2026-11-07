package hostruntime

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

var deniedNetworks = []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4"}

func validateNetworkRoute(destination string) error {
	if destination == "" || destination == "default" {
		return nil
	}
	p, err := netip.ParsePrefix(destination)
	if err != nil {
		a, e := netip.ParseAddr(destination)
		if e != nil {
			return errors.New("unrecognized host route")
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if !p.Addr().Is4() || p.Bits() == 0 {
		return nil
	}
	for _, reserved := range []string{"10.250.0.0/30", "10.251.0.0/30"} {
		if p.Overlaps(netip.MustParsePrefix(reserved)) {
			return errors.New("reserved smoke subnet overlaps existing route")
		}
	}
	return nil
}
func networkPolicy(table, ingress, egress string, outer bool) string {
	policy := "drop"
	nat := ""
	spoof := "iifname \"tap0\" ether saddr != 06:00:0a:fa:00:02 counter name mac_spoof_drops drop\n"
	if outer {
		policy = "accept"
		spoof = ""
		nat = fmt.Sprintf(`chain nat { type nat hook postrouting priority srcnat; policy accept; ip saddr 10.250.0.2 oifname "%s" masquerade; }`, egress)
	}
	guard := fmt.Sprintf(`chain ingress_guard { type filter hook prerouting priority -300; policy accept;
 %s
 iifname "%s" meta nfproto ipv6 counter name ipv6_drops drop
 iifname "%s" ip saddr != 10.250.0.2 counter name ip_spoof_drops drop
 }`, spoof, ingress, ingress)
	spoof = ""
	return fmt.Sprintf(`table inet %s {
 counter private_drops { }
 counter host_drops { }
 counter other_drops { }
 counter ip_spoof_drops { }
 counter mac_spoof_drops { }
 counter ipv6_drops { }
 set denied4 { type ipv4_addr; flags interval; elements = { %s } }
 %s
 chain input_guard { type filter hook input priority -20; policy %s;
 iifname "%s" counter name host_drops drop
 }
 chain guest_egress {
 ip daddr @denied4 counter name private_drops drop
 ip daddr 1.1.1.1 udp dport 53 accept
 ip daddr 1.1.1.1 tcp dport 53 accept
 meta nfproto ipv4 tcp dport { 80, 443 } accept
 counter name other_drops drop
 }
 chain forward_guard { type filter hook forward priority -20; policy %s;
 %s
 iifname "%s" oifname "%s" ip saddr 10.250.0.2 jump guest_egress
 iifname "%s" counter name other_drops drop
 oifname "%s" ip daddr 10.250.0.2 ct state established,related accept
 oifname "%s" counter name other_drops drop
 }
 %s
}
`, table, strings.Join(deniedNetworks, ", "), guard, policy, ingress, policy, spoof, ingress, egress, ingress, ingress, ingress, nat)
}
