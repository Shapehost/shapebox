package androidacceptance

import (
	"encoding/base64"
	"encoding/json"
	"os/exec"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/androidops"
	"github.com/shapehost/shapebox/internal/androidruntime"
	"github.com/shapehost/shapebox/internal/guestprotocol"
)

// Exercise the Python producer and the Go consumer together using only a
// temporary process tree, cgroup files and the fake Android runtime.
func TestPythonObserverHelperCgroup(t *testing.T) {
	t.Setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin") // Match ExternalObserver.run.
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("Python 3 required for the observer contract")
	}
	ref := MachineRef{ID: "m1", OperationID: strings.Repeat("a", 32), CurrentOperationID: strings.Repeat("a", 32)}
	o := observerScript(t, `exec python3 -IB - "$@" <<'PY'
import json, sys, tempfile
from pathlib import Path
sys.path.insert(0, str(Path('../../scripts/lab').resolve()))
from test_android_acceptance_observer import ObserverTests, OP, observer
fixture = ObserverTests()
with tempfile.TemporaryDirectory() as root:
    proc, groups = fixture.privilege_world(Path(root))
    verb = sys.argv[1]
    if verb == 'privilege':
        body = fixture.privilege_body(proc, groups)
    elif verb == 'cpu':
        (groups / OP / 'cpu.stat').write_text('usage_usec 123456\n')
        body = observer.cpu(OP, cgroups=groups, monotonic_ns=lambda: 77)
    else:
        raise ValueError(verb)
    print(json.dumps(dict(version=1, verb=verb, machine_id='m1', **body)))
PY`)
	p, err := o.Privilege(t.Context(), ref)
	if err != nil {
		t.Fatal(err)
	}
	if bad := PrivilegeVerdict(p); len(bad) != 0 {
		t.Fatal(bad)
	}
	profile := guestprotocol.AndroidProfile{Version: 1, ImageID: androidruntime.ImageID, Container: androidruntime.Container,
		RootDevice: androidruntime.RootDevice, DataDevice: androidruntime.DataDevice}
	b := androidops.Binding{Version: 2, GuestBootID: "01234567-89ab-cdef-0123-456789abcdef", AgentEpoch: strings.Repeat("e", 32),
		ProfileSHA256: profile.SHA256(), ContainerID: strings.Repeat("c", 64), ContainerEpoch: strings.Repeat("b", 64)}
	if p.Startup.BeforeBytes != 65536 || p.Startup.AfterBytes != 8192 || p.Startup.BindingSHA256 != p.Startup.binding(ref, b) {
		t.Fatal("observer and driver disagree on the initial startup")
	}
	sample, err := o.CPU(t.Context(), ref)
	if err != nil || sample.Cgroup != p.VMMCgroup || sample.UsageUSec != 123456 {
		t.Fatalf("mismatched CPU observation: %+v, %v", sample, err)
	}
}

// Exercise the actual observer CLI and driver decoder while replacing only
// the privileged runtime access. Reuse each reply against a different owner
// and a later runtime on the same machine.
func TestPythonObserverResumeOperations(t *testing.T) {
	t.Setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("Python 3 required for the observer contract")
	}
	ref := MachineRef{ID: "m1", OperationID: strings.Repeat("a", 32), CurrentOperationID: strings.Repeat("b", 32)}
	producer := observerScript(t, `set -e
python3 -IB - "$@" >"$0.$1" <<'PY'
import sys
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path('../../scripts/lab').resolve()))
from test_android_acceptance_observer import observer, FakeRuntime, INSPECT, CONTAINER, STORAGE, SETTINGS, SSH_LIST, ADB_LIST
rt = FakeRuntime({**STORAGE, INSPECT: CONTAINER,
                  ('/usr/bin/cat', '/etc/machine-id'): '1' * 32, ('/usr/bin/cat', '/etc/hostname'): 'host',
                  SETTINGS: 'abcdef', SSH_LIST: '', ADB_LIST: '',
                  ('/bin/busybox', 'date', '+%s'): '1800000000'})
with patch.object(observer.os, 'geteuid', return_value=0), patch.object(observer, 'runtime', return_value=(rt, {})) as runtime, patch.object(observer, 'exposure', return_value={'publish_all_ports': False, 'host_listeners': '', 'guest_listeners': ''}):
    observer.main(['--workspace', '/workspace', *sys.argv[1:]])
    runtime.assert_called_once_with('/workspace', 'a' * 32, 'b' * 32)
PY
cat "$0.$1"`)
	for verb, read := range map[string]func(ExternalObserver, MachineRef) error{
		"identity": func(o ExternalObserver, m MachineRef) error {
			id, err := o.Identity(t.Context(), m)
			if err == nil && id.AndroidDataInode != 1234 {
				t.Fatalf("unexpected Android data inode %d", id.AndroidDataInode)
			}
			return err
		},
		"readiness": func(o ExternalObserver, m MachineRef) error { _, err := o.Readiness(t.Context(), m); return err },
		"exposure":  func(o ExternalObserver, m MachineRef) error { _, err := o.Exposure(t.Context(), m); return err },
		"clock":     func(o ExternalObserver, m MachineRef) error { _, err := o.Clock(t.Context(), m); return err },
	} {
		t.Run(verb, func(t *testing.T) {
			if err := read(producer, ref); err != nil {
				t.Fatal(err)
			}
			replay := observerScript(t, `cat "`+producer.Path+`.$1"`)
			if err := read(replay, ref); err != nil {
				t.Fatal(err)
			}
			other := ref
			other.OperationID = strings.Repeat("c", 32)
			if read(replay, other) == nil {
				t.Fatal("different owner accepted")
			}
			other = ref
			other.CurrentOperationID = strings.Repeat("d", 32)
			if read(replay, other) == nil {
				t.Fatal("previous resume accepted")
			}
		})
	}
}

func TestExternalObserverExposurePublication(t *testing.T) {
	ref := MachineRef{ID: "m1", OperationID: "o", CurrentOperationID: "c"}
	x := goodExposure(ref.ID)
	x.RuntimeOperations = RuntimeOperations{ref.OperationID, ref.CurrentOperationID}
	raw, err := json.Marshal(x)
	if err != nil {
		t.Fatal(err)
	}
	const flag = `"publish_all_ports":false`
	prefix, suffix, found := strings.Cut(string(raw), flag+",")
	if !found {
		t.Fatal("expected explicit false in exposure fixture")
	}
	for _, tc := range []struct {
		name, field    string
		valid, enabled bool
	}{
		{"false", flag, true, false},
		{"true", `"publish_all_ports":true`, true, true},
		{"missing", "", false, false},
		{"null", `"publish_all_ports":null`, false, false},
		{"string", `"publish_all_ports":"false"`, false, false},
		{"number", `"publish_all_ports":0`, false, false},
		{"duplicate", `"publish_all_ports":true,"publish_all_ports":false`, false, false},
		{"unknown field", flag + `,"unknown":false`, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			field := tc.field
			if field != "" {
				field += ","
			}
			body := prefix + field + suffix
			o := observerScript(t, "printf '%s' '"+body+"'")
			got, err := o.Exposure(t.Context(), ref)
			if !tc.valid {
				if err == nil {
					t.Fatal("accepted invalid exposure")
				}
				return
			}
			if err != nil || got.PublishAllPorts != tc.enabled {
				t.Fatalf("publish_all_ports=%t, err=%v", got.PublishAllPorts, err)
			}
			var want string
			if tc.enabled {
				want = "PublishAllPorts is set"
			}
			if bad := strings.Join(ExposureVerdict(got), ";"); bad != want {
				t.Fatalf("verdict %q, want %q", bad, want)
			}
		})
	}
}

// Invoke the observer CLI with simulated command output, leaving the
// Python collection code and the Go decision and envelope checks intact.
func TestPythonObserverExposure(t *testing.T) {
	t.Setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("Python 3 required for the observer contract")
	}
	ref := MachineRef{ID: "m1", OperationID: strings.Repeat("a", 32), CurrentOperationID: strings.Repeat("b", 32)}
	for _, tc := range []struct {
		name, violation string
		refusal         bool
	}{
		{"complete", "", false},
		{"host_adb", "node host listens", false},
		{"guest_wildcard", "guest ADB listeners", false},
		{"publish_all", "PublishAllPorts", false},
		{"guest_partial", "", true},
		{"host_partial", "", true},
		{"guest_warning", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := goodExposure(ref.ID)
			switch tc.name {
			case "host_adb":
				x.HostListeners = x.GuestListeners
			case "guest_wildcard":
				x.GuestListeners = strings.Replace(x.GuestListeners, "127.0.0.1:", "*:", 1)
			case "publish_all":
				x.PublishAllPorts = true
			case "guest_partial":
				x.GuestListeners += "\nLISTEN 0 1 *:22"
			case "host_partial":
				x.HostListeners += "\nLISTEN 0 1 *:22"
			}
			raw, err := json.Marshal(x)
			if err != nil {
				t.Fatal(err)
			}
			o := observerScript(t, `exec python3 -IB - "$@" <<'PY'
import base64, json, sys
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path('../../scripts/lab').resolve()))
from test_android_acceptance_observer import FakeRuntime, observer
x = json.loads(base64.b64decode('`+base64.StdEncoding.EncodeToString(raw)+`'))
ss = ('/usr/bin/ss', '-H', '-ltn')
commands = {
    ss: x['guest_listeners'],
    ('/usr/sbin/iptables', '-S', 'INPUT'): x['firewall_input_v4'],
    ('/usr/sbin/ip6tables', '-S', 'INPUT'): x['firewall_input_v6'],
    ('/usr/sbin/iptables', '-S', 'DOCKER-USER'): x['firewall_docker_user'],
    ('/usr/bin/ls', '/sys/class/net'): ' '.join(x['guest_interfaces']),
}
for template, key in [('NetworkSettings.Ports', 'container_ports'), ('HostConfig.PortBindings', 'port_bindings'),
                      ('HostConfig.PublishAllPorts', 'publish_all_ports'), ('HostConfig.NetworkMode', 'network_mode')]:
    commands[('/usr/bin/docker', 'inspect', '--format', '{{json .' + template + '}}', observer.CONTAINER)] = json.dumps(x[key])
class Runtime(FakeRuntime):
    def command(self, *args, **kwargs):
        result = super().command(*args, **kwargs)
        if args == ss and '`+tc.name+`' == 'guest_warning':
            result['stderr'] = 'partial socket dump'
        return result
proof = {'prepared': {'network_mode': x['runtime_network_mode']}}
with patch.object(observer.os, 'geteuid', return_value=0), patch.object(observer, 'runtime', return_value=(Runtime(commands), proof)), patch.object(observer, 'host_listeners', return_value=x['host_listeners']):
    try:
        observer.main(['--workspace', '/workspace', *sys.argv[1:]])
    except RuntimeError as err:
        expected = {'guest_partial': 'Invalid guest listener observation',
                    'host_partial': 'Invalid host listener observation',
                    'guest_warning': 'Incomplete guest listener scan'}
        if str(err) == expected.get('`+tc.name+`'):
            raise SystemExit(73)
        raise
PY`)
			got, err := o.Exposure(t.Context(), ref)
			if tc.refusal {
				if err == nil || err.Error() != "observer exposure failed: exit status 73" {
					t.Fatal("expected producer refusal", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			bad := ExposureVerdict(got)
			if tc.violation == "" && len(bad) != 0 || tc.violation != "" && (len(bad) != 1 || !strings.HasPrefix(bad[0], tc.violation)) {
				t.Fatal("unexpected exposure verdict", bad)
			}
		})
	}
}
