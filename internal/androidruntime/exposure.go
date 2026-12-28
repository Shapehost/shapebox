package androidruntime

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"regexp"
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

// Keep the startup command bound aligned with guestprotocol.MaxFrame.
const maxCommandOutput = 64 << 10

// InspectPublicationDisabled checks the raw one-container Docker inspect
// response before typed decoding can conflate absent or null with false,
// or merge repeated HostConfig objects. Unrelated Docker fields may vary.
func InspectPublicationDisabled(raw []byte) bool {
	var list []json.RawMessage
	if len(raw) > maxCommandOutput || json.Unmarshal(raw, &list) != nil || len(list) != 1 {
		return false
	}
	host := inspectField(list[0], "HostConfig")
	return string(inspectField(host, "PublishAllPorts")) == "false"
}

// inspectField accepts exactly one canonical occurrence. Reject alternate
// casing too because encoding/json also maps it onto the typed field.
// Each input is a complete JSON value from the enclosing decoder.
func inspectField(object json.RawMessage, name string) json.RawMessage {
	d := json.NewDecoder(bytes.NewReader(object))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return nil
	}
	var found json.RawMessage
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return nil
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return nil
		}
		if k, ok := key.(string); ok && strings.EqualFold(k, name) {
			if k != name || found != nil {
				return nil
			}
			found = value
		}
	}
	return found
}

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

var (
	listenerLine   = regexp.MustCompile("^[ -~\\t]+$")
	listenerNumber = regexp.MustCompile("^[0-9]+$")
	listenerZone   = regexp.MustCompile("^[a-zA-Z0-9_.-]+$")
)

// ss can print a bound interface inside or just after IPv6 brackets.
func listenerPort(endpoint string, peer bool) (int, bool) {
	i := strings.LastIndexByte(endpoint, ':')
	if i <= 0 {
		return 0, false
	}
	host, port := endpoint[:i], endpoint[i+1:]
	if host != "*" {
		bracketed := strings.HasPrefix(host, "[")
		if bracketed {
			base, suffix, ok := strings.Cut(host[1:], "]")
			if !ok || (suffix != "" && !strings.HasPrefix(suffix, "%")) {
				return 0, false
			}
			host = base + suffix
		}
		addr, zone, scoped := strings.Cut(host, "%")
		if scoped && !listenerZone.MatchString(zone) {
			return 0, false
		}
		ip, err := netip.ParseAddr(addr)
		if err != nil || bracketed != ip.Is6() {
			return 0, false
		}
	}
	if peer && port == "*" {
		return 0, true
	}
	if !listenerNumber.MatchString(port) {
		return 0, false
	}
	p, err := strconv.ParseUint(port, 10, 16)
	return int(p), err == nil && p != 0
}

// ADBListenerAddresses returns all local ADB endpoints from numeric ss -H -ltn
// output. An empty table is valid on a host. A malformed row invalidates
// the entire observation, including previously parsed endpoints.
func ADBListenerAddresses(raw string) ([]string, bool) {
	if raw == "" {
		return nil, true
	}
	var found []string
	for line := range strings.SplitSeq(strings.TrimSuffix(raw, "\n"), "\n") {
		f := strings.Fields(line)
		if !listenerLine.MatchString(line) || len(f) != 5 || f[0] != "LISTEN" ||
			!listenerNumber.MatchString(f[1]) || !listenerNumber.MatchString(f[2]) {
			return nil, false
		}
		port, localOK := listenerPort(f[3], false)
		if _, peerOK := listenerPort(f[4], true); !localOK || !peerOK {
			return nil, false
		}
		if port == ADBDevicePort || port == ADBServerPort {
			found = append(found, f[3])
		}
	}
	return found, true
}

// ADBListeners inspects `ss -H -ltn` output, which observes actual listening
// sockets rather than Docker's requested publication. Any listener on an ADB
// port (5555 or 5037) must be exactly 127.0.0.1; wildcard IPv4, IPv6 ([::],
// [::1], mapped addresses), interface-scoped and unparseable addresses fail
// closed. Listeners on other ports are outside this policy. ok reports whether
// the whole table satisfied the policy; device and server report the loopback
// adbd publication and loopback ADB server respectively.
func ADBListeners(raw []byte) (device, server, ok bool) {
	endpoints, valid := ADBListenerAddresses(string(raw))
	if !valid || len(raw) == 0 {
		return false, false, false
	}
	for _, endpoint := range endpoints {
		// The parser validated the numeric port and retained the exact address.
		i := strings.LastIndexByte(endpoint, ':')
		host := endpoint[:i]
		port, _ := strconv.ParseUint(endpoint[i+1:], 10, 16)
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
