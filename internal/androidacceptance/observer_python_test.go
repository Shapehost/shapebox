package androidacceptance

import (
	"os/exec"
	"strings"
	"testing"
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
    print(json.dumps(dict(body, version=1, verb=verb, machine_id='m1')))
PY`)
	p, err := o.Privilege(t.Context(), ref)
	if err != nil {
		t.Fatal(err)
	}
	if bad := PrivilegeVerdict(p); len(bad) != 0 {
		t.Fatal(bad)
	}
	sample, err := o.CPU(t.Context(), ref)
	if err != nil || sample.Cgroup != p.VMMCgroup || sample.UsageUSec != 123456 {
		t.Fatalf("mismatched CPU observation: %+v, %v", sample, err)
	}
}
