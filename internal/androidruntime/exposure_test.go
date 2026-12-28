package androidruntime

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestADBListenersRequireExactLoopback(t *testing.T) {
	base := "LISTEN 0 4096 127.0.0.1:5555 0.0.0.0:*\nLISTEN 0 4096 127.0.0.1:5037 0.0.0.0:*"
	if device, server, ok := ADBListeners([]byte(base + "\nLISTEN 0 4096 [::]:8080 [::]:*\nLISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:*")); !ok || !device || !server {
		t.Fatal("loopback ADB with unrelated listeners refused")
	}
	if device, server, ok := ADBListeners([]byte("LISTEN 0 4096 127.0.0.1:5037 0.0.0.0:*")); !ok || device || !server {
		t.Fatal("absent device listener misreported")
	}
	for _, socket := range []string{"0.0.0.0:5555", "*:5555", "[::]:5555", "[::1]:5555", "[::ffff:127.0.0.1]:5555", "127.0.0.1%eth0:5555", "10.0.2.15:5555", "0.0.0.0:5037", "[::]:5037", "*:5037", "localhost:5555", "127.0.0.1:", "127.0.0.1:x", ":5555"} {
		if _, _, ok := ADBListeners([]byte(base + "\nLISTEN 0 4096 " + socket + " *:*")); ok {
			t.Fatal("ADB exposure accepted", socket)
		}
	}
	for _, bad := range []string{
		strings.Replace(base, " 0.0.0.0:*", "", 1),
		strings.Replace(base, "LISTEN", "CLOSED", 1),
		strings.Replace(base, " 0 ", " -1 ", 1),
		strings.Replace(base, "0.0.0.0:*", "bad", 1),
		base + " extra", base + "\n\n", base + "\nLISTEN 0 128 *:22",
	} {
		if device, server, valid := ADBListeners([]byte(bad)); valid || device || server {
			t.Errorf("accepted incomplete listener evidence %q", bad)
		}
	}
	if _, _, ok := ADBListeners([]byte(base + "\ntruncated")); ok {
		t.Fatal("malformed table accepted")
	}
}

func TestPublicationAllowsOnlyLoopbackADB(t *testing.T) {
	good := map[string][]PortBinding{ADBContainerPort: {{HostIP: "127.0.0.1", HostPort: "5555"}}}
	if !ValidPortBindings(good) || !ValidRuntimePorts(good, true) {
		t.Fatal("fixed publication refused")
	}
	if ValidRuntimePorts(nil, true) || !ValidRuntimePorts(nil, false) {
		t.Fatal("live publication presence not enforced for a running container")
	}
	if !ValidRuntimePorts(map[string][]PortBinding{ADBContainerPort: good[ADBContainerPort], "8080/tcp": nil}, true) {
		t.Fatal("unpublished exposed port refused")
	}
	for name, bindings := range map[string]map[string][]PortBinding{
		"wildcard":    {ADBContainerPort: {{HostIP: "", HostPort: "5555"}}},
		"ipv4-any":    {ADBContainerPort: {{HostIP: "0.0.0.0", HostPort: "5555"}}},
		"ipv6-any":    {ADBContainerPort: {{HostIP: "::", HostPort: "5555"}}},
		"ipv6-lo":     {ADBContainerPort: {{HostIP: "::1", HostPort: "5555"}}},
		"dual-stack":  {ADBContainerPort: {{HostIP: "127.0.0.1", HostPort: "5555"}, {HostIP: "::", HostPort: "5555"}}},
		"ephemeral":   {ADBContainerPort: {{HostIP: "127.0.0.1", HostPort: ""}}},
		"other-port":  {ADBContainerPort: {{HostIP: "127.0.0.1", HostPort: "15555"}}},
		"extra-port":  {ADBContainerPort: good[ADBContainerPort], "8080/tcp": {{HostIP: "127.0.0.1", HostPort: "8080"}}},
		"udp":         {"5555/udp": {{HostIP: "127.0.0.1", HostPort: "5555"}}},
		"server-port": {ADBContainerPort: good[ADBContainerPort], "5037/tcp": {{HostIP: "127.0.0.1", HostPort: "5037"}}},
	} {
		if ValidPortBindings(bindings) || ValidRuntimePorts(bindings, true) {
			t.Fatal("foreign publication accepted", name)
		}
	}
}

func TestStartRefusesForeignPublication(t *testing.T) {
	for name, mutate := range map[string]func(*container){
		"publish-all": func(c *container) { c.HostConfig.PublishAllPorts = true },
		"ipv6-config": func(c *container) { c.HostConfig.PortBindings[ADBContainerPort][0].HostIP = "::" },
		"wildcard":    func(c *container) { c.HostConfig.PortBindings[ADBContainerPort][0].HostIP = "" },
		"extra-port": func(c *container) {
			c.HostConfig.PortBindings["8080/tcp"] = []PortBinding{{HostIP: "127.0.0.1", HostPort: "8080"}}
		},
		"live-ipv6": func(c *container) {
			c.NetworkSettings.Ports[ADBContainerPort] = append(c.NetworkSettings.Ports[ADBContainerPort], PortBinding{HostIP: "::", HostPort: "5555"})
		},
		"live-extra": func(c *container) {
			c.NetworkSettings.Ports["9000/tcp"] = []PortBinding{{HostIP: "0.0.0.0", HostPort: "9000"}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeRunner{exists: true, image: true, c: fixedContainer()}
			mutate(&f.c)
			if Start(context.Background(), f) == nil || count(f, "start")+count(f, "create")+count(f, "load") != 0 {
				t.Fatal("foreign publication started", f.calls)
			}
		})
	}
	// A running container must report its live loopback publication.
	f := &fakeRunner{exists: true, image: true, c: fixedContainer()}
	f.c.State.Running, f.c.State.Pid = true, 42
	f.c.NetworkSettings.Ports = nil
	if Start(context.Background(), f) == nil {
		t.Fatal("running container without observed publication accepted")
	}
}

func TestStartRequiresADBFirewallBeforeContainerWork(t *testing.T) {
	f := &fakeRunner{}
	if e := Start(context.Background(), f); e != nil {
		t.Fatal(e)
	}
	want := map[string]bool{}
	for _, bin := range []string{"/usr/sbin/iptables", "/usr/sbin/ip6tables"} {
		for _, port := range []string{"5037", "5555"} {
			want[bin+" -w 5 -C INPUT ! -i lo -p tcp --dport "+port+" -j DROP"] = true
		}
	}
	want["/usr/sbin/iptables -w 5 -C DOCKER-USER ! -i lo -p tcp --dport 5555 -j DROP"] = true
	for _, c := range f.calls {
		delete(want, c)
	}
	if len(want) != 0 {
		t.Fatal("missing ADB firewall checks", want)
	}
	for _, tc := range []struct{ bin, rule, stage string }{
		{"ip6tables", "INPUT ! -i lo -p tcp --dport 5555 -j DROP", "firewall_input"},
		{"iptables", "INPUT ! -i lo -p tcp --dport 5037 -j DROP", "firewall_input"},
		{"iptables", "DOCKER-USER ! -i lo -p tcp --dport 5555 -j DROP", "firewall_forward"},
	} {
		t.Run(tc.bin+" "+tc.rule, func(t *testing.T) {
			// A missing rule (-C fails) is inserted; refusing the insert as well
			// must stop startup before any image or container work.
			r := &refuseBoth{fakeRunner: &fakeRunner{}, bin: tc.bin, rule: tc.rule}
			err := Start(context.Background(), r)
			if err == nil || err.Error() != "Android startup unconfirmed (stage="+tc.stage+")" {
				t.Fatal("startup continued without ADB firewall", err)
			}
			for _, c := range r.calls {
				if strings.HasPrefix(c, "/usr/bin/docker ") {
					t.Fatal("container work before firewall", c)
				}
			}
		})
	}
}

type refuseBoth struct {
	*fakeRunner
	bin, rule string
}

func (r *refuseBoth) Run(ctx context.Context, bin string, args ...string) ([]byte, error) {
	cmd := strings.Join(args, " ")
	if bin != "/usr/bin/docker" {
		r.calls = append(r.calls, bin+" "+cmd)
		if strings.HasSuffix(bin, "/"+r.bin) && len(args) > 3 && strings.Join(args[3:], " ") == r.rule {
			return nil, errors.New("refused")
		}
		return nil, nil
	}
	return r.fakeRunner.Run(ctx, bin, args...)
}
