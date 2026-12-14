//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type smokeNetwork struct {
	namespace, outer, inner, table, uplink string
	linkOwned, tableOwned                  bool
	linkUncertain, tableUncertain          bool
	executor                               func(context.Context, string, string, ...string) ([]byte, error)
	lock                                   *os.File
	// limits is the complete per-guest limit set for the namespace table.
	limits runtimeprofile.NetworkLimits
	// probeExec replaces the guest exec in tests; nil means guestExec.
	probeExec func(context.Context, string, string, []string) ([]byte, error)
}

func newSmokeNetwork(id, namespace string) *smokeNetwork {
	return &smokeNetwork{namespace: namespace, outer: "aco" + id[:10], inner: "aci" + id[:10], table: "acsm_" + id[:10], limits: runtimeprofile.DefaultNetworkLimits()}
}
func networkCommand(ctx context.Context, input string, binary string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	cmd.WaitDelay = time.Second
	// N3, LNX-18 (a): a child of a fresh create's window holds the owner lock.
	if lock := createWindowLock(ctx); lock != nil {
		cmd.ExtraFiles = []*os.File{lock}
	}
	var out bytes.Buffer
	cmd.Stdout = &limitedNetworkOutput{buffer: &out}
	cmd.Stderr = &serialBound{}
	if input != "" {
		cmd.Stdin = strings.NewReader(input)
	}
	if e := cmd.Run(); e != nil {
		return nil, boundedCommandFailure("bounded network command failed", binary, e)
	}
	return out.Bytes(), nil
}

type limitedNetworkOutput struct{ buffer *bytes.Buffer }

func (b *limitedNetworkOutput) Write(p []byte) (int, error) {
	if b.buffer.Len()+len(p) > 1<<20 {
		return 0, errors.New("network observation exceeds bound")
	}
	return b.buffer.Write(p)
}
func (n *smokeNetwork) run(ctx context.Context, input, binary string, args ...string) ([]byte, error) {
	if n.executor != nil {
		return n.executor(ctx, input, binary, args...)
	}
	return networkCommand(ctx, input, binary, args...)
}
func (n *smokeNetwork) ns(ctx context.Context, input string, binary string, args ...string) ([]byte, error) {
	return n.run(ctx, input, "/usr/sbin/ip", append([]string{"netns", "exec", n.namespace, binary}, args...)...)
}
func (n *smokeNetwork) preflight(ctx context.Context) error {
	fd, e := unix.Open("/run/shapebox-helper-network.lock", unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if e != nil {
		return e
	}
	n.lock = os.NewFile(uintptr(fd), "smoke network lock")
	st, e := n.lock.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || !ownedByCurrentUser(st) {
		return errors.New("invalid network lock")
	}
	if e = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); e != nil {
		return errors.New("another smoke owns host network reservation")
	}
	forward, e := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if e != nil || strings.TrimSpace(string(forward)) != "1" {
		return errors.New("host forwarding requires explicit prior provisioning")
	}
	data, e := n.run(ctx, "", "/usr/sbin/ip", "-j", "-4", "route", "show", "table", "all")
	if e != nil {
		return e
	}
	var routes []struct {
		Destination string `json:"dst"`
	}
	if json.Unmarshal(data, &routes) != nil {
		return errors.New("invalid route observation")
	}
	for _, r := range routes {
		if e = validateNetworkRoute(r.Destination); e != nil {
			return e
		}
	}
	data, e = n.run(ctx, "", "/usr/sbin/ip", "-j", "address", "show")
	if e != nil {
		return e
	}
	var links []struct {
		Name      string `json:"ifname"`
		Addresses []struct {
			Family string `json:"family"`
			Local  string `json:"local"`
			Prefix int    `json:"prefixlen"`
		} `json:"addr_info"`
	}
	if json.Unmarshal(data, &links) != nil {
		return errors.New("invalid link observation")
	}
	for _, l := range links {
		if l.Name == n.outer || l.Name == n.inner {
			return errors.New("network link already exists")
		}
		for _, a := range l.Addresses {
			if a.Family == "inet" {
				if e = validateNetworkRoute(a.Local + "/" + strconv.Itoa(a.Prefix)); e != nil {
					return e
				}
			}
		}
	}
	data, e = n.run(ctx, "", "/usr/sbin/ip", "-j", "-4", "route", "show", "default")
	if e != nil {
		return e
	}
	var defaults []struct {
		Dev string `json:"dev"`
	}
	if json.Unmarshal(data, &defaults) != nil || len(defaults) != 1 || !regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`).MatchString(defaults[0].Dev) {
		return errors.New("one unambiguous uplink required")
	}
	n.uplink = defaults[0].Dev
	data, e = n.run(ctx, "", "/usr/sbin/nft", "-j", "list", "ruleset")
	if e != nil {
		return e
	}
	var rules struct {
		Objects []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(data, &rules) != nil {
		return errors.New("invalid firewall observation")
	}
	forwardChains := map[string]bool{}
	for _, obj := range rules.Objects {
		var table struct {
			Name string `json:"name"`
		}
		if raw := obj["table"]; raw != nil {
			if json.Unmarshal(raw, &table) != nil {
				return errors.New("invalid table")
			}
			if table.Name == n.table {
				return errors.New("network table already exists")
			}
		}
		var chain struct{ Family, Table, Name, Hook, Policy string }
		if raw := obj["chain"]; raw != nil {
			if json.Unmarshal(raw, &chain) != nil {
				return errors.New("invalid chain")
			}
			if chain.Hook == "forward" {
				if chain.Policy != "accept" {
					return errors.New("existing forward policy requires integration")
				}
				forwardChains[chain.Family+"/"+chain.Table+"/"+chain.Name] = true
			}
		}
	}
	for _, obj := range rules.Objects {
		var rule struct{ Family, Table, Chain string }
		if raw := obj["rule"]; raw != nil {
			if json.Unmarshal(raw, &rule) != nil {
				return errors.New("invalid rule")
			}
			if forwardChains[rule.Family+"/"+rule.Table+"/"+rule.Chain] {
				return errors.New("existing forwarding rules require integration")
			}
		}
	}
	return nil
}
func (n *smokeNetwork) setup(ctx context.Context, uid uint32) error {
	if !n.limits.Complete() {
		return ErrInvalid
	}
	if e := n.preflight(ctx); e != nil {
		return e
	}
	if _, e := n.ns(ctx, smokeNamespacePolicy(n.table, n.inner, n.limits), "/usr/sbin/nft", "-f", "-"); e != nil {
		return e
	}
	if _, e := n.run(ctx, networkPolicy(n.table, n.outer, n.uplink, true, n.limits), "/usr/sbin/nft", "-f", "-"); e != nil {
		n.tableUncertain = true
		return e
	}
	n.tableOwned = true
	ip := func(args ...string) error { _, e := n.run(ctx, "", "/usr/sbin/ip", args...); return e }
	nsip := func(args ...string) error { _, e := n.ns(ctx, "", "/usr/sbin/ip", args...); return e }
	if e := ip("link", "add", n.outer, "type", "veth", "peer", "name", n.inner); e != nil {
		n.linkUncertain = true
		return e
	}
	n.linkOwned = true
	for _, args := range [][]string{{"link", "set", n.inner, "netns", n.namespace}, {"address", "add", "10.251.0.1/30", "dev", n.outer}} {
		if e := ip(args...); e != nil {
			return e
		}
	}
	for _, args := range [][]string{{"address", "add", "10.251.0.2/30", "dev", n.inner}, {"tuntap", "add", "tap0", "mode", "tap", "user", strconv.Itoa(int(uid))}, {"address", "add", "10.250.0.1/30", "dev", "tap0"}} {
		if e := nsip(args...); e != nil {
			return e
		}
	}
	for _, name := range []string{n.inner, "tap0"} {
		if _, e := n.ns(ctx, "", "/usr/sbin/sysctl", "-q", "-w", "net.ipv6.conf."+name+".disable_ipv6="+map[bool]string{true: "0", false: "1"}[name == "tap0"]); e != nil {
			return e
		}
		if e := nsip("link", "set", name, "up"); e != nil {
			return e
		}
	}
	if _, e := n.ns(ctx, "", "/usr/sbin/sysctl", "-q", "-w", "net.ipv4.ip_forward=1"); e != nil {
		return e
	}
	if e := ip("link", "set", n.outer, "up"); e != nil {
		return e
	}
	if e := nsip("route", "add", "default", "via", "10.251.0.1", "dev", n.inner); e != nil {
		return e
	}
	return ip("route", "add", "10.250.0.0/30", "via", "10.251.0.2", "dev", n.outer)
}
func (n *smokeNetwork) cleanup(ctx context.Context) error {
	defer func() {
		if n.lock != nil {
			n.lock.Close()
			n.lock = nil
		}
	}()
	if e := n.verifyUncertain(ctx); e != nil {
		return e
	}
	if n.linkOwned {
		if _, e := n.run(ctx, "", "/usr/sbin/ip", "link", "del", n.outer); e != nil {
			return e
		}
		n.linkOwned = false
	}
	if n.tableOwned {
		if _, e := n.run(ctx, "", "/usr/sbin/nft", "delete", "table", "inet", n.table); e != nil {
			return e
		}
		n.tableOwned = false
	}
	return nil
}
func (n *smokeNetwork) counters(ctx context.Context) (map[string]uint64, error) {
	data, e := n.ns(ctx, "", "/usr/sbin/nft", "-j", "list", "table", "inet", n.table)
	if e != nil {
		return nil, e
	}
	return parseNetworkCounters(data)
}

// parseNetworkCounters returns every named counter of one listed table. The
// three guest-egress drop counters are required.
func parseNetworkCounters(data []byte) (map[string]uint64, error) {
	out, e := namedNetworkCounters(data)
	if e != nil {
		return nil, e
	}
	for _, name := range []string{"private_drops", "host_drops", "other_drops"} {
		if _, ok := out[name]; !ok {
			return nil, errors.New("missing network counter")
		}
	}
	return out, nil
}

// namedNetworkCounters returns every named counter of one listed table.
func namedNetworkCounters(data []byte) (map[string]uint64, error) {
	var rules struct {
		Objects []struct {
			Counter *struct {
				Name    string `json:"name"`
				Packets uint64 `json:"packets"`
			} `json:"counter"`
		} `json:"nftables"`
	}
	if json.Unmarshal(data, &rules) != nil {
		return nil, errors.New("invalid network counter observation")
	}
	out := map[string]uint64{}
	for _, obj := range rules.Objects {
		if obj.Counter != nil {
			out[obj.Counter.Name] = obj.Counter.Packets
		}
	}
	return out, nil
}
func (n *smokeNetwork) probe(ctx context.Context, vsock string) (result *NetworkEvidence, err error) {
	limits := n.limits
	result = &NetworkEvidence{Mode: "restricted_ipv4_egress", Limits: &limits}
	exec := guestExec
	if n.probeExec != nil {
		exec = n.probeExec
	}
	call := func(id string, args ...string) error {
		result.FailedStage = id
		_, e := exec(ctx, vsock, id, append([]string{"/bin/busybox"}, args...))
		return e
	}
	// The ARP guard (SEC-06) drops ARP from a forged guest source, so the
	// spoof probes pin the gateway neighbour first, as the pool probe does:
	// each forged packet must reach the counted inet guard.
	result.FailedStage = "gateway-mac-observation"
	links, e := n.ns(ctx, "", "/usr/sbin/ip", "-j", "link", "show")
	if e != nil {
		return result, e
	}
	gatewayMAC, e := poolGatewayMAC(links)
	if e != nil {
		return result, e
	}
	if e := call("net-config", "sh", "-c", `set -eu; /bin/busybox ip link set eth0 up; /bin/busybox ip addr add 10.250.0.2/30 dev eth0; /bin/busybox ip route add default via 10.250.0.1; echo nameserver 1.1.1.1 > /etc/resolv.conf`); e != nil {
		return result, e
	}
	if e := call("dns-allow", "nslookup", "example.com", "1.1.1.1"); e != nil {
		return result, e
	}
	result.DNS = true
	if e := call("http-allow", "wget", "-T", "2", "-q", "-O", "/dev/null", "http://example.com"); e != nil {
		return result, e
	}
	result.HTTP = true
	if e := call("tcp443-allow", "nc", "-w", "1", "1.1.1.1", "443"); e != nil {
		return result, e
	}
	result.TCP443 = true
	// SEC-59: each deny probe must prove its own drop (network_deny_probe_linux.go).
	flows := denyProbeFlows(smokeDenyProbeAddresses)
	result.FailedStage = "deny-probe-table"
	attempted, e := installDenyProbeTable(ctx, n.ns, flows)
	if attempted {
		defer func() {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if e := removeDenyProbeTable(cleanupCtx, n.ns); e != nil {
				result.FailedStage = "deny-probe-cleanup"
				result.IPv6Observation = ""
				err = errors.Join(err, e)
			}
		}()
	}
	if e != nil {
		return result, e
	}
	evidence := denyProbeEvidence{ns: n.ns, flows: flows, counters: n.counters, call: call}
	negative := func(id, counter string, args ...string) error {
		o, e := evidence.run(ctx, id, counter, args...)
		result.recordIPv6Observation(id, o, e)
		if e != nil {
			return e
		}
		if !o.proven {
			return fmt.Errorf("negative network probe lacks enforced drop evidence (execution_failed=%t, counter_before=%d, counter_after=%d, own_flow_entered=%d, own_flow_passed=%d)", o.execution != nil, o.before[counter], o.after[counter], o.entered, o.passed)
		}
		result.Counters = o.after
		return nil
	}
	for _, p := range []struct {
		id, ip, port, counter string
		passed                *bool
	}{{"private-deny", "10.0.0.1", "443", "private_drops", &result.PrivateDenied}, {"metadata-deny", "169.254.169.254", "80", "private_drops", &result.MetadataDenied}, {"gateway-deny", "10.250.0.1", "22", "host_drops", &result.GatewayDenied}, {"port-deny", "1.1.1.1", "22", "other_drops", &result.OtherPortDenied}} {
		if e := negative(p.id, p.counter, "nc", "-w", "1", p.ip, p.port); e != nil {
			return result, e
		}
		*p.passed = true
	}
	if e := call("spoof-ip-config", "sh", "-c", smokeSpoofIPConfiguration(gatewayMAC)); e != nil {
		return result, e
	}
	if e := negative("spoof-ip-deny", "ip_spoof_drops", "nc", "-w", "1", "1.1.1.1", "443"); e != nil {
		return result, e
	}
	result.SpoofedIPDenied = true
	if e := call("ipv6-config", "ip", "-6", "addr", "add", "2001:db8::2/64", "dev", "eth0"); e != nil {
		return result, e
	}
	if e := negative("ipv6-deny", "ipv6_drops", "ping6", "-I", "eth0", "-c", "1", "-W", "1", "2001:db8::1"); e != nil {
		return result, e
	}
	result.IPv6Denied = true
	if e := call("restore-ip", "sh", "-c", smokeSpoofMACConfiguration(gatewayMAC)); e != nil {
		return result, e
	}
	if e := negative("spoof-mac-deny", "mac_spoof_drops", "nc", "-w", "1", "1.1.1.1", "443"); e != nil {
		return result, e
	}
	result.SpoofedMACDenied = true
	result.FailedStage = ""
	return result, nil
}

var smokeGateway = poolAddresses{PersistentNetworkConfig: PersistentNetworkConfig{Gateway: "10.250.0.1"}}

func smokeSpoofIPConfiguration(gatewayMAC string) string {
	return "set -eu; /bin/busybox ip addr del 10.250.0.2/30 dev eth0; /bin/busybox ip addr add 10.250.0.6/24 dev eth0; /bin/busybox ip route replace default via 10.250.0.1; " + poolGatewayNeighbor(smokeGateway, gatewayMAC)
}

// smokeSpoofMACConfiguration restores the assigned address, then forges the
// MAC. The link reset drops the neighbour and default route, so both are set
// again after the final link up.
func smokeSpoofMACConfiguration(gatewayMAC string) string {
	return "set -eu; /bin/busybox ip addr del 10.250.0.6/24 dev eth0; /bin/busybox ip addr add 10.250.0.2/30 dev eth0; /bin/busybox ip route replace default via 10.250.0.1; /bin/busybox ip link set eth0 down; /bin/busybox ip link set eth0 address 06:00:0a:fa:00:03; /bin/busybox ip link set eth0 up; /bin/busybox ip route replace default via 10.250.0.1; " + poolGatewayNeighbor(smokeGateway, gatewayMAC)
}

func (n *smokeNetwork) verifyUncertain(ctx context.Context) error {
	if n.linkUncertain {
		data, e := n.run(ctx, "", "/usr/sbin/ip", "-j", "link", "show")
		if e != nil {
			return e
		}
		var links []struct {
			Name string `json:"ifname"`
		}
		if json.Unmarshal(data, &links) != nil {
			return errors.New("uncertain network link state")
		}
		for _, link := range links {
			if link.Name == n.outer || link.Name == n.inner {
				return errors.New("uncertain network link retained for recovery")
			}
		}
		n.linkUncertain = false
	}
	if n.tableUncertain {
		data, e := n.run(ctx, "", "/usr/sbin/nft", "-j", "list", "tables")
		if e != nil {
			return e
		}
		var list struct {
			Objects []struct {
				Table *struct {
					Name string `json:"name"`
				} `json:"table"`
			} `json:"nftables"`
		}
		if json.Unmarshal(data, &list) != nil {
			return errors.New("uncertain firewall state")
		}
		for _, obj := range list.Objects {
			if obj.Table != nil && obj.Table.Name == n.table {
				return errors.New("uncertain firewall table retained for recovery")
			}
		}
		n.tableUncertain = false
	}
	return nil
}
