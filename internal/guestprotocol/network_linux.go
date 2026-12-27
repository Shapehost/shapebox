//go:build linux

package guestprotocol

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"
)

var errNetworkState = errors.New("guest network state unconfirmed")

type linuxNetworkBackend struct {
	run      func(context.Context, string, ...string) ([]byte, error)
	readDNS  func() (string, error)
	writeDNS func() error
	readIPv6 func() (bool, error)
}

func newLinuxNetworkBackend() *linuxNetworkBackend {
	return &linuxNetworkBackend{run: networkCommand, readDNS: readNetworkDNS, writeDNS: writeNetworkDNS, readIPv6: readNetworkIPv6}
}

// A promoted bytes.Buffer.ReadFrom would let os/exec's io.Copy bypass Write.
type boundedNetworkOutput struct {
	buf      bytes.Buffer
	overflow bool
}

func (b *boundedNetworkOutput) Bytes() []byte { return b.buf.Bytes() }

func (b *boundedNetworkOutput) Write(p []byte) (int, error) {
	if len(p) > MaxFrame-b.buf.Len() {
		b.overflow = true
		return 0, errNetworkState
	}
	return b.buf.Write(p)
}

func networkCommand(ctx context.Context, binary string, args ...string) ([]byte, error) {
	c := exec.CommandContext(ctx, binary, args...)
	return captureNetworkCommand(c, binary == "/usr/bin/ss")
}

func captureNetworkCommand(c *exec.Cmd, rejectDiagnostics bool) ([]byte, error) {
	c.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	c.WaitDelay = time.Second
	var b, diagnostics boundedNetworkOutput
	c.Stdout = &b
	c.Stderr = io.Discard
	// A partial socket dump can have a successful exit status. Never
	// return a prefix or publish the diagnostic as observation data.
	if rejectDiagnostics {
		c.Stderr = &diagnostics
	}
	if e := c.Run(); e != nil || b.overflow || diagnostics.overflow || len(diagnostics.Bytes()) != 0 {
		return nil, errNetworkState
	}
	return b.Bytes(), nil
}

func (b *linuxNetworkBackend) ip(ctx context.Context, args ...string) ([]byte, error) {
	return b.run(ctx, "/usr/sbin/ip", args...)
}

type networkLink struct {
	Index     int      `json:"ifindex"`
	Name      string   `json:"ifname"`
	MAC       string   `json:"address"`
	Flags     []string `json:"flags"`
	Addresses []struct {
		Family string `json:"family"`
		Local  string `json:"local"`
		Prefix int    `json:"prefixlen"`
	} `json:"addr_info"`
}

func (b *linuxNetworkBackend) link(ctx context.Context) (networkLink, error) {
	raw, e := b.ip(ctx, "-j", "address", "show", "dev", "eth0")
	var links []networkLink
	if e != nil || json.Unmarshal(raw, &links) != nil || len(links) != 1 || links[0].Name != "eth0" || links[0].Index <= 0 {
		return networkLink{}, errNetworkState
	}
	return links[0], nil
}
func (b *linuxNetworkBackend) Observe(ctx context.Context) (NetworkObservation, error) {
	l, e := b.link(ctx)
	if e != nil {
		return NetworkObservation{}, e
	}
	o := NetworkObservation{IfIndex: l.Index}
	for _, f := range l.Flags {
		if f == "UP" {
			o.Up = true
		}
	}
	if len(l.Addresses) != 1 || l.Addresses[0].Family != "inet" || l.Addresses[0].Prefix != 30 {
		return o, errNetworkState
	}
	for slot := 1; slot <= 32; slot++ {
		if l.Addresses[0].Local == fmt.Sprintf("10.252.0.%d", slot*4+2) {
			o.Config = NetworkConfig{Slot: slot, GuestCIDR: fmt.Sprintf("%s/30", l.Addresses[0].Local), Gateway: fmt.Sprintf("10.252.0.%d", slot*4+1), MAC: l.MAC}
			break
		}
	}
	raw, e := b.ip(ctx, "-j", "-4", "route", "show", "table", "all", "dev", "eth0")
	var routes []struct {
		Destination string `json:"dst"`
		Gateway     string `json:"gateway"`
		Dev         string `json:"dev"`
		Type        string `json:"type"`
		Table       any    `json:"table"`
	}
	if e != nil || json.Unmarshal(raw, &routes) != nil || len(routes) > 5 {
		return o, errNetworkState
	}
	defaults, connected := 0, 0
	seen := map[string]bool{}
	for _, r := range routes {
		key := r.Type + ":" + r.Destination
		if seen[key] || (r.Dev != "" && r.Dev != "eth0") {
			return o, errNetworkState
		}
		seen[key] = true
		table := fmt.Sprint(r.Table)
		main := r.Table == nil || table == "main" || table == "254"
		switch {
		case r.Destination == "default" && (r.Type == "" || r.Type == "unicast") && main && r.Gateway == o.Config.Gateway:
			defaults++
		case r.Destination == fmt.Sprintf("10.252.0.%d/30", o.Config.Slot*4) && (r.Type == "" || r.Type == "unicast") && main && r.Gateway == "":
			connected++
		case r.Type == "local" && r.Destination == l.Addresses[0].Local && r.Gateway == "" && (table == "local" || table == "255"):
		case r.Type == "broadcast" && (r.Destination == fmt.Sprintf("10.252.0.%d", o.Config.Slot*4) || r.Destination == fmt.Sprintf("10.252.0.%d", o.Config.Slot*4+3)) && r.Gateway == "" && (table == "local" || table == "255"):
		default:
			return o, errNetworkState
		}
	}
	if defaults != 1 || connected != 1 {
		return o, errNetworkState
	}
	raw, e = b.ip(ctx, "-j", "-4", "neigh", "show", "dev", "eth0")
	var neighbors []struct {
		IP    string   `json:"dst"`
		Dev   string   `json:"dev"`
		MAC   string   `json:"lladdr"`
		State []string `json:"state"`
	}
	if e != nil || json.Unmarshal(raw, &neighbors) != nil || len(neighbors) != 1 || neighbors[0].IP != o.Config.Gateway || (neighbors[0].Dev != "" && neighbors[0].Dev != "eth0") || len(neighbors[0].State) != 1 || neighbors[0].State[0] != "PERMANENT" {
		return o, errNetworkState
	}
	o.Config.GatewayMAC = neighbors[0].MAC
	if !o.Config.Valid() {
		return o, errNetworkState
	}
	o.DNS, e = b.readDNS()
	if e != nil {
		return o, errNetworkState
	}
	o.IPv6Disabled, e = b.readIPv6()
	if e != nil {
		return o, errNetworkState
	}
	return o, nil
}
func (b *linuxNetworkBackend) Apply(ctx context.Context, index int, c NetworkConfig) error {
	if index <= 0 || !c.Valid() {
		return errNetworkState
	}
	// Every retry starts down and removes all prior IPv4 routes and neighbors,
	// including permanent ARP. An interrupted operation never receives an ack.
	applyIP := func(args ...string) error {
		l, e := b.link(ctx)
		if e != nil || l.Index != index {
			return errNetworkState
		}
		if _, e = b.ip(ctx, args...); e != nil {
			return errNetworkState
		}
		return nil
	}
	steps := [][]string{
		{"link", "set", "dev", "eth0", "down"},
		{"-4", "route", "flush", "table", "all", "dev", "eth0"},
		{"-4", "neigh", "flush", "dev", "eth0", "nud", "all"},
		{"-4", "address", "flush", "dev", "eth0"},
		{"link", "set", "dev", "eth0", "address", c.MAC},
		{"address", "add", c.GuestCIDR, "dev", "eth0"},
	}
	for _, args := range steps {
		if e := applyIP(args...); e != nil {
			return e
		}
	}

	if _, e := b.run(ctx, "/usr/sbin/sysctl", "-q", "-w", "net.ipv6.conf.eth0.disable_ipv6=1"); e != nil {
		return errNetworkState
	}
	if e := b.writeDNS(); e != nil {
		return errNetworkState
	}
	// Linux installs the connected subnet route when the link goes UP. Only
	// then is the canonical gateway reachable for default-route installation.
	// This guest link is not the host egress gate: that gate must remain closed
	// until the caller validates our complete, exact readback acknowledgement.
	for _, args := range [][]string{
		{"link", "set", "dev", "eth0", "up"},
		{"route", "add", "default", "via", c.Gateway, "dev", "eth0"},
		{"neigh", "replace", c.Gateway, "lladdr", c.GatewayMAC, "nud", "permanent", "dev", "eth0"},
	} {
		if e := applyIP(args...); e != nil {
			return e
		}
	}
	return nil
}
func readNetworkDNS() (string, error) {
	fd, e := unix.Open("/etc/resolv.conf", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		return "", e
	}
	f := os.NewFile(uintptr(fd), "resolv.conf")
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 || st.Nlink != 1 || st.Mode&0022 != 0 || st.Size > 256 {
		return "", errNetworkState
	}
	raw, e := io.ReadAll(io.LimitReader(f, 257))
	if e != nil || string(raw) != "nameserver 1.1.1.1\n" {
		return "", errNetworkState
	}
	return "1.1.1.1", nil
}
func writeNetworkDNS() error {
	// Existing resolver must be a plain owned file; never replace systemd symlinks.
	if _, e := readNetworkDNS(); e != nil {
		return e
	}
	dir, e := unix.Open("/etc", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	defer unix.Close(dir)
	var st unix.Stat_t
	if unix.Fstat(dir, &st) != nil || st.Uid != 0 || st.Mode&0022 != 0 {
		return errNetworkState
	}
	name := ".agents-cloud-rebind-resolv"
	fd, e := unix.Openat(dir, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0644)
	if e != nil {
		return e
	}
	defer unix.Unlinkat(dir, name, 0)
	f := os.NewFile(uintptr(fd), name)
	_, e = f.WriteString("nameserver 1.1.1.1\n")
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	if e = unix.Renameat(dir, name, dir, "resolv.conf"); e != nil {
		return e
	}
	return unix.Fsync(dir)
}
func readNetworkIPv6() (bool, error) {
	b, e := os.ReadFile("/proc/sys/net/ipv6/conf/eth0/disable_ipv6")
	return strings.TrimSpace(string(b)) == "1", e
}

// ServeWithFirecrackerNetworkRebind must only be selected for a qualified static
// eth0 image with network managers disabled. It does not enable host NIC restore.
func ServeWithFirecrackerNetworkRebind(ctx context.Context, listener net.Listener) error {
	raw, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	boot := strings.TrimSpace(string(raw))
	if e != nil || !shutdownBoot.MatchString(boot) {
		listener.Close()
		return errNetworkState
	}
	support := &shutdownSupport{boot: boot, sync: syncShutdownFilesystems, poweroff: requestFirecrackerShutdown}
	return serveWithNetwork(ctx, listener, SweepGuestFiles, func(ctx context.Context) (ownedPTY, error) { return NewPTYManager(ctx) }, support, newLinuxNetworkBackend())
}
func (n *networkCoordinator) handle(ctx context.Context, q Request, next func(context.Context, Request) Response) Response {
	out := Response{Version: Version, ID: q.ID}
	if q.Op == "network_rebind" {
		if q.AndroidAction != nil || q.Android != nil || q.NetworkObserve != nil || q.Version != Version || q.Network == nil || q.ID != q.Network.ResumeOperationID || q.Shutdown != nil || q.Exec != nil || q.Clock != nil || q.File != nil || q.PTY != nil || q.Discover != nil {
			out.Error = "invalid_request"
			return out
		}
		out.Network, out.Error = n.rebind(ctx, *q.Network)
		return out
	}
	if q.Op == "network_observe" {
		if q.Version != Version || len(q.ID) == 0 || len(q.ID) > 128 || q.NetworkObserve == nil || q.AndroidAction != nil || q.Android != nil || q.Network != nil || q.Shutdown != nil || q.Exec != nil || q.Clock != nil || q.File != nil || q.PTY != nil || q.Discover != nil {
			out.Error = "invalid_request"
			return out
		}
		out.NetworkState, out.Error = n.observe(ctx, *q.NetworkObserve)
		return out
	}
	if q.Network != nil || q.NetworkObserve != nil {
		out.Error = "invalid_request"
		return out
	}
	out = next(ctx, q)
	if q.Op == "ready" && out.Error == "" {
		out.Capabilities = append(out.Capabilities, NetworkRebindCapability)
		out.NetworkBootID = n.boot
	}
	return out
}
