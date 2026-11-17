package androidruntime

import (
	"strconv"
	"strings"
)

// ADB exposure policy. The guest publishes exactly one Docker port: container
// adbd 5555/tcp on guest loopback 127.0.0.1:5555. The guest ADB server listens on
// loopback 127.0.0.1:5037. No other Docker publication is part of the profile,
// and no control-plane or node route forwards either port.
const (
	ADBContainerPort = "5555/tcp"
	ADBHostIP        = "127.0.0.1"
	ADBHostPort      = "5555"
	ADBServerPort    = 5037
	ADBDevicePort    = 5555
)

// PortBinding mirrors one Docker inspect HostConfig.PortBindings or
// NetworkSettings.Ports entry.
type PortBinding struct {
	HostIP   string `json:"HostIp"`
	HostPort string
}

func exactADBBinding(b []PortBinding) bool {
	return len(b) == 1 && b[0].HostIP == ADBHostIP && b[0].HostPort == ADBHostPort
}

// ValidPortBindings accepts only the configured publication set: exactly one
// key, 5555/tcp, bound once to 127.0.0.1:5555. Wildcard (empty, 0.0.0.0, ::),
// IPv6, extra host ports and any additional container port are refused.
func ValidPortBindings(bindings map[string][]PortBinding) bool {
	if len(bindings) != 1 {
		return false
	}
	b, ok := bindings[ADBContainerPort]
	return ok && exactADBBinding(b)
}

// ValidRuntimePorts checks Docker's live NetworkSettings.Ports. Image-exposed
// but unpublished ports are reported with no bindings and are tolerated; any
// actual host binding other than the single loopback ADB publication is
// refused. requireADB demands that publication be present (running container).
func ValidRuntimePorts(ports map[string][]PortBinding, requireADB bool) bool {
	seen := false
	for port, b := range ports {
		if len(b) == 0 {
			continue
		}
		if port != ADBContainerPort || !exactADBBinding(b) {
			return false
		}
		seen = true
	}
	return seen || !requireADB
}

// splitListener splits an `ss -H -ltn` local address such as 127.0.0.1:5555,
// [::]:5555, *:5037 or 127.0.0.1%lo:5555 at its final colon.
func splitListener(addr string) (string, int, bool) {
	i := strings.LastIndexByte(addr, ':')
	if i <= 0 || i == len(addr)-1 {
		return "", 0, false
	}
	port, e := strconv.Atoi(addr[i+1:])
	if e != nil || port < 0 || port > 65535 {
		return "", 0, false
	}
	return addr[:i], port, true
}

// ADBListeners inspects `ss -H -ltn` output, which observes actual listening
// sockets rather than Docker's requested publication. Any listener on an ADB
// port (5555 or 5037) must be exactly 127.0.0.1; wildcard IPv4, IPv6 ([::],
// [::1], mapped addresses), interface-scoped and unparseable addresses fail
// closed. Listeners on other ports are outside this policy. ok reports whether
// the whole table satisfied the policy; device and server report the loopback
// adbd publication and loopback ADB server respectively.
func ADBListeners(raw []byte) (device, server, ok bool) {
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			return false, false, false
		}
		host, port, parsed := splitListener(f[3])
		if !parsed {
			return false, false, false
		}
		if port != ADBDevicePort && port != ADBServerPort {
			continue
		}
		if host != ADBHostIP {
			return false, false, false
		}
		if port == ADBDevicePort {
			device = true
		} else {
			server = true
		}
	}
	return device, server, true
}
