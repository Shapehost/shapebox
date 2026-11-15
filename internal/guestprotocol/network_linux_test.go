//go:build linux

package guestprotocol

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// Kernel-shaped observations exercise the real parser, including stale permanent
// neighbors and non-default routes. Commands never run against the test host.
func networkJSON(c NetworkConfig) map[string]string {
	return map[string]string{
		"-j address show dev eth0":            fmt.Sprintf(`[{"ifindex":3,"ifname":"eth0","address":%q,"flags":["UP"],"addr_info":[{"family":"inet","local":%q,"prefixlen":30}]}]`, c.MAC, strings.TrimSuffix(c.GuestCIDR, "/30")),
		"-j -4 route show table all dev eth0": fmt.Sprintf(`[{"dst":"default","gateway":%q,"dev":"eth0"},{"dst":%q,"dev":"eth0","protocol":"kernel","scope":"link"},{"type":"local","dst":%q,"dev":"eth0","table":"local"}]`, c.Gateway, fmt.Sprintf("10.252.0.%d/30", c.Slot*4), strings.TrimSuffix(c.GuestCIDR, "/30")),
		"-j -4 neigh show dev eth0":           fmt.Sprintf(`[{"dst":%q,"dev":"eth0","lladdr":%q,"state":["PERMANENT"]}]`, c.Gateway, c.GatewayMAC),
	}
}
func jsonNetworkBackend(data map[string]string) *linuxNetworkBackend {
	return &linuxNetworkBackend{run: func(_ context.Context, _ string, args ...string) ([]byte, error) {
		v, ok := data[strings.Join(args, " ")]
		if !ok {
			return nil, errors.New("unexpected command")
		}
		return []byte(v), nil
	}, readDNS: func() (string, error) { return "1.1.1.1", nil }, readIPv6: func() (bool, error) { return true, nil }, writeDNS: func() error { return nil }}
}
func TestNetworkLinuxExactReadbackRejectsStaleState(t *testing.T) {
	for _, kind := range []string{"valid", "filtered-dev", "old-arp", "old-default", "extra-route", "extra-address", "old-mac", "ipv6", "dns"} {
		t.Run(kind, func(t *testing.T) {
			c := rebindConfig(2)
			data := networkJSON(c)
			b := jsonNetworkBackend(data)
			switch kind {
			case "filtered-dev":
				for key, value := range data {
					data[key] = strings.ReplaceAll(value, `,"dev":"eth0"`, "")
				}
			case "old-arp":
				data["-j -4 neigh show dev eth0"] = strings.Replace(data["-j -4 neigh show dev eth0"], c.Gateway, "10.252.0.5", 1)
			case "old-default":
				data["-j -4 route show table all dev eth0"] = strings.Replace(data["-j -4 route show table all dev eth0"], c.Gateway, "10.252.0.5", 1)
			case "extra-route":
				key := "-j -4 route show table all dev eth0"
				data[key] = strings.TrimSuffix(data[key], "]") + `,{"dst":"192.168.0.0/16","dev":"eth0"}]`
			case "extra-address":
				key := "-j address show dev eth0"
				var links []map[string]any
				json.Unmarshal([]byte(data[key]), &links)
				links[0]["addr_info"] = append(links[0]["addr_info"].([]any), map[string]any{"family": "inet", "local": "10.252.0.6", "prefixlen": 30})
				raw, _ := json.Marshal(links)
				data[key] = string(raw)
			case "old-mac":
				key := "-j address show dev eth0"
				data[key] = strings.Replace(data[key], c.MAC, rebindConfig(1).MAC, 1)
			case "ipv6":
				b.readIPv6 = func() (bool, error) { return false, nil }
			case "dns":
				b.readDNS = func() (string, error) { return "127.0.0.1", nil }
			}
			o, e := b.Observe(context.Background())
			valid := e == nil && o.matches(c)
			if valid != (kind == "valid" || kind == "filtered-dev") {
				t.Fatalf("readback accepted=%v error=%v", valid, e)
			}
		})
	}
}
func TestNetworkLinuxEachPartialMutationCanRetryOnlyExactRequest(t *testing.T) {
	// Ten external mutations plus resolver publication are each independently
	// failed after their effect; the coordinator must withhold acknowledgement.
	for failAt := 1; failAt <= 11; failAt++ {
		t.Run(fmt.Sprint(failAt), func(t *testing.T) {
			q := rebindFixture()
			data := networkJSON(q.SourceConfig)
			b := jsonNetworkBackend(data)
			base := b.run
			mutations := 0
			linkIsUp := true
			var calls []string
			applyEffect := func(key string) error {
				if strings.Contains(key, "route add default") && !linkIsUp {
					return errors.New("Nexthop has invalid gateway: connected route absent while link down")
				}
				if strings.HasSuffix(key, "link set dev eth0 down") {
					linkIsUp = false
				}
				if strings.HasSuffix(key, "link set dev eth0 up") {
					linkIsUp = true
				}
				mutations++
				calls = append(calls, key)
				if strings.HasSuffix(key, "link set dev eth0 up") {
					for k, v := range networkJSON(q.TargetConfig) {
						data[k] = v
					}
				}
				if mutations == failAt {
					return errors.New("lost completion")
				}
				return nil
			}
			b.run = func(ctx context.Context, binary string, args ...string) ([]byte, error) {
				key := strings.Join(args, " ")
				if strings.HasPrefix(key, "-j ") {
					return base(ctx, binary, args...)
				}
				return nil, applyEffect(binary + " " + key)
			}
			b.writeDNS = func() error { return applyEffect("resolver") }
			n := newNetworkCoordinator(q.GuestBootID, q.AgentEpoch, b)
			if r, e := n.rebind(context.Background(), q); r != nil || e == "" {
				t.Fatal("partial acknowledged")
			}
			before := mutations
			foreign := q
			foreign.RuntimeID = strings.Repeat("f", 32)
			if _, e := n.rebind(context.Background(), foreign); e != "network_rebind_conflict" || mutations != before {
				t.Fatal("foreign retry mutated")
			}
			// Disable failure, keeping partial kernel state and pending authority.
			mutations = 100
			if r, e := n.rebind(context.Background(), q); e != "" || r.ValidateFor(q) != nil {
				t.Fatalf("retry failed %s", e)
			}
			must := []string{"/usr/sbin/ip -4 route flush table all dev eth0", "/usr/sbin/ip -4 neigh flush dev eth0 nud all", "/usr/sbin/ip -4 address flush dev eth0"}
			for _, s := range must {
				if !slices.Contains(calls, s) {
					t.Fatalf("missing stale cleanup %s", s)
				}
			}
			before = mutations
			if _, e := n.rebind(context.Background(), q); e != "" || mutations != before {
				t.Fatal("completed retry mutated")
			}
		})
	}
}
func TestNetworkLinuxInterfaceReplacementRefusesMutation(t *testing.T) {
	data := networkJSON(rebindConfig(1))
	b := jsonNetworkBackend(data)
	if e := b.Apply(context.Background(), 4, rebindConfig(2)); e == nil {
		t.Fatal("replaced eth0 accepted")
	}
}
func TestNetworkWireOptInAndMixedPayloadRefusal(t *testing.T) {
	q := rebindFixture()
	n, _ := rebindModel(q)
	ready := Request{Version: 1, ID: "ready", Op: "ready"}
	if r := Handle(ready); slices.Contains(r.Capabilities, NetworkRebindCapability) {
		t.Fatal("default advertises network")
	}
	enabled := n.handle(context.Background(), ready, HandleContext)
	if !slices.Contains(enabled.Capabilities, NetworkRebindCapability) || enabled.NetworkBootID != q.GuestBootID {
		t.Fatal("opt in missing")
	}
	req := Request{Version: 1, ID: q.ResumeOperationID, Op: "network_rebind", Network: &q}
	if r := Handle(req); r.Error == "" {
		t.Fatal("default mutates")
	}
	for _, op := range []string{"ready", "exec", "shutdown", "clock_sync", "file", "pty", "pty_discover"} {
		mixed := req
		mixed.Op = op
		if r := n.handle(context.Background(), mixed, HandleContext); r.Error != "invalid_request" {
			t.Fatalf("mixed %s accepted", op)
		}
	}
	req.Exec = &ExecRequest{}
	if r := n.handle(context.Background(), req, HandleContext); r.Error != "invalid_request" {
		t.Fatal("mixed network accepted")
	}
	req.Exec = nil
	r := n.handle(context.Background(), req, HandleContext)
	if r.Network == nil || !reflect.DeepEqual(r.Network.Observed.Config, q.TargetConfig) {
		t.Fatal("typed response missing")
	}
}

func TestNetworkListenerRetainsAuthorityAcrossConnections(t *testing.T) {
	q := rebindFixture()
	_, backend := rebindModel(q)
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	manager := &shutdownTestPTY{}
	support := &shutdownSupport{boot: q.GuestBootID, sync: func(context.Context) error { return nil }, poweroff: func(context.Context) error { t.Error("unexpected poweroff"); return nil }}
	done := make(chan error, 1)
	go func() {
		done <- serveWithNetwork(ctx, listener, func(context.Context, time.Time) error { return nil }, func(context.Context) (ownedPTY, error) { return manager, nil }, support, backend)
	}()
	rpc := func(req Request) Response {
		t.Helper()
		conn, e := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
		if e != nil {
			t.Fatal(e)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		if e = WriteFrame(conn, req); e != nil {
			t.Fatal(e)
		}
		var r Response
		if e = ReadFrame(conn, &r); e != nil {
			t.Fatal(e)
		}
		return r
	}
	ready := rpc(Request{Version: 1, ID: "ready", Op: "ready"})
	if ready.NetworkBootID != q.GuestBootID || ready.PTYAgentEpoch != q.AgentEpoch || !slices.Contains(ready.Capabilities, NetworkRebindCapability) {
		t.Fatalf("wrong listener identity %+v", ready)
	}
	req := Request{Version: 1, ID: q.ResumeOperationID, Op: "network_rebind", Network: &q}
	first := rpc(req)
	second := rpc(req)
	if first.Network == nil || first.Network.ValidateFor(q) != nil || !reflect.DeepEqual(first, second) {
		t.Fatal("reconnect lost exact replay")
	}
	mixed := Request{Version: 1, ID: shutdownFixture().StopOperationID, Op: "shutdown", Shutdown: ptrShutdown(shutdownFixture()), Network: &q}
	if r := rpc(mixed); r.Error != "invalid_request" {
		t.Fatal("shutdown wrapper accepted mixed payload")
	}
	cancel()
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("listener did not stop")
	}
	if backend.applyCalls != 1 || !manager.closed.Load() {
		t.Fatal("listener state or cleanup lost")
	}
}
func ptrShutdown(q ShutdownRequest) *ShutdownRequest { return &q }
