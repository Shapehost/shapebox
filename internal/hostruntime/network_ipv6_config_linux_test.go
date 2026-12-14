package hostruntime

import (
	"os/exec"
	"strings"
	"testing"
)

func TestIPv6ProbeConfigurationGuard(t *testing.T) {
	// Replace all guest calls. No real interface, sleeps, or sysctl writes.
	const shim = `
busybox() {
 case "$*" in
   "sysctl -q -w net.ipv6.conf.eth0.disable_ipv6=0") echo enable ;;
   "ip -6 addr add 2001:db8::2/64 dev eth0") echo add ;;
   "ip -6 route get 2001:db8::1")
     if [ "$mode" = error ]; then exit 2; fi
     if [ "$mode" = delayed ] && [ "$i" = 0 ]; then echo "dev eth0 src ::1"; else echo "$routeResult"; fi ;;
   "sleep 0.1") echo wait ;;
   *) exit 3 ;;
 esac
}
mode=$1
routeResult=$2
`
	for _, tc := range []struct {
		mode, route string
		ok          bool
		waits       int
	}{
		{"ready", "dev eth0 src 2001:db8::2", true, 0},
		{"delayed", "2001:db8::1 from :: dev eth0  src 2001:db8::2  metric 256", true, 1},
		{"wrong-device", "dev eth1 src 2001:db8::2", false, 22},
		{"wrong-source", "dev eth0 src 2001:db8::20", false, 22},
		{"tentative", "dev eth0 src ::1", false, 22},
		{"error", "", false, 0},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			body := strings.ReplaceAll(ipv6ProbeConfiguration, "/bin/busybox", "busybox")
			c := exec.Command("/bin/sh", "-c", shim+body, "config", tc.mode, tc.route)
			c.Env = []string{"PATH=/nonexistent"}
			out, err := c.CombinedOutput()
			if (err == nil) != tc.ok || string(out) != "enable\nadd\n"+strings.Repeat("wait\n", tc.waits) {
				t.Fatalf("unexpected configuration: %q, %v", out, err)
			}
		})
	}
}
