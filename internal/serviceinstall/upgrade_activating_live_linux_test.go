package serviceinstall

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Exercise systemd's actual property encoding while a notify service is
// waiting for READY=1. The synthetic sleeper never sends that notification.
func TestUpgradeActivatingHelperLive(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_ACTIVATING") == "" {
		t.Skip("requires an opted-in disposable GitHub-hosted Ubuntu runner")
	}
	comm, err := os.ReadFile("/proc/1/comm")
	if os.Getenv("SHAPEBOX_TEST_ACTIVATING") != "github-hosted-ubuntu-24.04" || os.Getenv("GITHUB_ACTIONS") != "true" ||
		os.Getenv("ImageOS") != "ubuntu24" || os.Geteuid() != 0 || err != nil || string(comm) != "systemd\n" {
		t.Fatal("expected root on a disposable GitHub-hosted Ubuntu 24.04 runner with systemd")
	}
	t.Run("node_policy", func(t *testing.T) { probeServicePolicy(t, nodeUnitName, false) })
	t.Run("helper_activation", func(t *testing.T) { probeServicePolicy(t, helperUnitName, false) })
}

func probeServicePolicy(t *testing.T, service string, skipStart bool) {
	var nonce [16]byte
	rand.Read(nonce[:])
	name := "notifyprobe" + hex.EncodeToString(nonce[:]) + ".service"
	path := "/run/systemd/system/" + name
	// Limit the temporary helper to one start even if the test process
	// disappears while the manager is waiting for readiness.
	unit := `[Unit]
StartLimitIntervalSec=5min
StartLimitBurst=1
[Service]
Type=notify
OOMPolicy=continue
NotifyAccess=main
Delegate=cpu memory pids
User=root
Group=61002
Restart=on-failure
RestartSec=10s
ExecStart=/usr/bin/sleep 60
TimeoutStartSec=45s
TimeoutStopSec=40s
[Install]
WantedBy=multi-user.target
`
	if skipStart {
		if service != helperUnitName {
			t.Fatal("only the temporary notify helper can test a skipped start")
		}
		unit = strings.Replace(unit, "ExecStart=", "ExecCondition=/usr/bin/false\nExecStart=", 1)
	}
	if service == nodeUnitName {
		// The hosted fixture provisions the helper group only. Load the
		// node policy without ever starting a process under the numeric UID.
		unit = `[Unit]
StartLimitIntervalSec=300
StartLimitBurst=5
[Service]
Type=simple
SuccessExitStatus=77
RestartPreventExitStatus=77
User=61002
Group=61002
Restart=on-failure
RestartSec=10s
TimeoutStopSec=30s
ExecStart=/usr/bin/sleep 60
`
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		t.Fatal("cannot create exclusive temporary unit")
	}
	defer f.Close()
	original, err := f.Stat()
	if err != nil {
		t.Fatal("cannot identify temporary unit")
	}
	owned := func() bool {
		info, err := os.Lstat(path)
		return err == nil && os.SameFile(info, original)
	}
	const ctl = "/usr/bin/systemctl"
	started := false
	defer func() {
		// Independent of the request timeout. Never stop or remove a
		// replacement file, including after a partially failed start.
		ctx, cancel := context.WithTimeout(context.Background(), 65*time.Second)
		defer cancel()
		if !owned() {
			t.Error("temporary unit identity lost before cleanup")
			return
		}
		if started {
			if t.Failed() {
				diagnostic, finish := context.WithTimeout(ctx, 2*time.Second)
				status, _ := command(diagnostic, ctl, "show", name, "--all", "--no-pager", "--property=ExecMainCode,ExecMainStatus,Result,ActiveState,SubState")
				finish()
				logActivationFields(t, status)
			}
			stop, done := context.WithTimeout(ctx, 50*time.Second)
			_, err := runBoundedServiceCommand(stop, ctl, "stop", name)
			done()
			if err != nil {
				t.Error("temporary unit stop failed")
			} else {
				// Read the temporary unit again before removing its fragment.
				if !probeGroupUnpopulated(name) {
					t.Error("temporary helper cgroup still populated or unverifiable")
				}
				raw, err := command(ctx, ctl, "show", name, "--all", "--no-pager", "--property=Id,FragmentPath,ActiveState,SubState,MainPID,ControlPID,Job,NRestarts")
				if err != nil || !owned() {
					t.Error("temporary unit stop readback unavailable")
				} else {
					for _, field := range []string{"Id=" + name, "FragmentPath=" + path, "ActiveState=inactive", "SubState=dead", "MainPID=0", "ControlPID=0", "Job=", "NRestarts=0"} {
						if !hasActivationField(raw, field) {
							logActivationFields(t, raw)
							t.Error("temporary helper did not settle after stop")
							break
						}
					}
				}
			}
		}
		if !owned() || os.Remove(path) != nil {
			t.Error("temporary unit cleanup failed")
			return
		}
		if _, err := command(ctx, ctl, "daemon-reload"); err != nil {
			t.Error("temporary unit removal reload failed")
		}
	}()
	if n, err := f.WriteString(unit); err != nil || n != len(unit) || f.Sync() != nil {
		t.Fatal("cannot write temporary unit")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	defer cancel()
	if _, err := command(ctx, ctl, "daemon-reload"); err != nil {
		t.Fatal("temporary unit reload failed")
	}
	source, err := command(ctx, ctl, "show", name, "--all", "--no-pager", "--property=FragmentPath,DropInPaths,ActiveState,Job")
	if err != nil || !owned() || !hasActivationField(source, "FragmentPath="+path) || !hasActivationField(source, "DropInPaths=") ||
		!hasActivationField(source, "ActiveState=inactive") || !hasActivationField(source, "Job=") {
		t.Fatal("temporary unit is not the expected inactive fragment")
	}
	if service == nodeUnitName {
		const properties = "Id,FragmentPath,ActiveState,Job," + activePolicyProperties
		raw, err := command(ctx, ctl, "show", name, "--all", "--no-pager", "--property="+properties)
		values := make(map[string]string)
		for line := range strings.SplitSeq(strings.TrimSuffix(string(raw), "\n"), "\n") {
			key, value, ok := strings.Cut(line, "=")
			if _, found := values[key]; !ok || found {
				t.Fatal("invalid node policy property")
			}
			values[key] = value
		}
		if err != nil || !owned() || len(values) != 1+strings.Count(properties, ",") || values["Id"] != name || values["FragmentPath"] != path || values["ActiveState"] != "inactive" || !hasActivationField(raw, "Job=") || !activeUnitPolicy(nodeUnitName, values) {
			logActivationFields(t, raw)
			t.Fatal("unexpected systemd node launch policy")
		}
		return
	}
	started = true
	if skipStart {
		probeSkippedHelper(t, ctx, name)
		return
	}
	if _, err := command(ctx, ctl, "--no-block", "--job-mode=fail", "start", name); err != nil {
		t.Fatal("temporary unit start failed")
	}
	var previous activatingHelper
	for pass := range 2 {
		var raw []byte
		for {
			raw, err = command(ctx, ctl, "show", name, "--all", "--no-pager", "--property="+runningServiceProperties(helperUnitName))
			if err != nil || ctx.Err() != nil {
				t.Fatal("cannot inspect activating service")
			}
			if pass != 0 || !hasActivationField(raw, "MainPID=0") {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if !owned() || !hasActivationField(raw, "Id="+name) || !hasActivationField(raw, "FragmentPath="+path) ||
			!hasActivationField(raw, "ControlGroup=/system.slice/"+name) {
			t.Fatal("unexpected service identity or cgroup")
		}
		pid := 0
		for line := range strings.SplitSeq(string(raw), "\n") {
			if value, ok := strings.CutPrefix(line, "MainPID="); ok {
				pid, _ = strconv.Atoi(value)
			}
		}
		policy, err := command(ctx, ctl, "show", name, "--no-pager", "--property="+helperPolicyFields)
		if err != nil || !hasActivationField(policy, "ControlGroup=/system.slice/"+name) {
			t.Fatal("temporary helper policy unavailable")
		}
		mappedPolicy := strings.Replace(string(policy), "ControlGroup=/system.slice/"+name+"\n", "ControlGroup="+helperMemoryCgroup+"\n", 1)
		if err := verifyHelperMemoryValues([]byte(mappedPolicy), pid, 0, nil); err != nil {
			t.Fatal(err)
		}
		group, err := boundedMemoryRead("/proc/" + strconv.Itoa(pid) + "/cgroup")
		// Check both views independently. Keep collecting property diagnostics
		// on mismatch so a failed run identifies every unsupported field.
		if err != nil || string(group) != "0::/system.slice/"+name+"\n" {
			t.Errorf("unexpected temporary service cgroup (pid %d, read error %v, membership %.256q)", pid, err, group)
		}
		events, err := boundedMemoryRead("/sys/fs/cgroup/system.slice/" + name + "/cgroup.events")
		if err != nil || string(events) != "populated 1\nfrozen 0\n" {
			t.Fatal("temporary helper cgroup is not live and thawed")
		}
		procs, err := boundedMemoryRead("/sys/fs/cgroup/system.slice/" + name + "/cgroup.procs")
		if err != nil || string(procs) != strconv.Itoa(pid)+"\n" {
			t.Errorf("expected exactly the temporary main process in the unit cgroup (read error %v, members %.80q)", err, procs)
		}
		// Check the actual one-start fixture limit independently before
		// mapping the three asserted service identity fields.
		if !hasActivationField(raw, "StartLimitIntervalUSec=5min") || !hasActivationField(raw, "StartLimitBurst=1") {
			logActivationFields(t, raw)
			t.Fatal("temporary helper start limit")
		}
		mapped := strings.NewReplacer("Id="+name+"\n", "Id="+helperUnitName+"\n",
			"FragmentPath="+path+"\n", "FragmentPath="+unitPath(helperUnitName)+"\n",
			"ControlGroup=/system.slice/"+name+"\n", "ControlGroup="+helperMemoryCgroup+"\n").Replace(string(raw))
		if _, err := parseActivatingHelper([]byte(mapped), pid); err == nil {
			t.Fatal("one-start fixture accepted as production helper")
		}
		// Only this parser sample uses five. The live helper retains its
		// one-start cap. The inactive node exercises the real five-start policy.
		mapped = strings.Replace(mapped, "StartLimitBurst=1\n", "StartLimitBurst=5\n", 1)
		sample, err := parseActivatingHelper([]byte(mapped), pid)
		if err != nil {
			logActivationFields(t, raw)
			t.Fatal("mapped helper activation sample refused")
		}
		job, err := command(ctx, ctl, "show", sample.job, "--all", "--no-pager", "--property=Id,Unit,JobType,State")
		if err != nil || !hasActivationField(job, "Unit="+name) ||
			!activatingStartJob([]byte(strings.Replace(string(job), "Unit="+name+"\n", "Unit="+helperUnitName+"\n", 1)), sample.job) {
			logActivationFields(t, job)
			t.Fatal("real activation job refused")
		}
		if pass != 0 && sample != previous {
			t.Fatal("activation changed between samples")
		}
		previous = sample
	}
}

// MainPID alone misses descendants. A completed systemd stop may
// already have removed the cgroup. Only accept absence below a live slice.
func probeGroupUnpopulated(name string) bool {
	const slice = "/sys/fs/cgroup/system.slice"
	group := slice + "/" + name
	raw, err := boundedMemoryRead(group + "/cgroup.events")
	if err == nil {
		return string(raw) == "populated 0\nfrozen 0\n"
	}
	if _, err := os.Lstat(group); !os.IsNotExist(err) {
		return false
	}
	info, err := os.Lstat(slice)
	return err == nil && info.IsDir()
}

func hasActivationField(raw []byte, field string) bool {
	return strings.Contains("\n"+string(raw), "\n"+field+"\n")
}

func logActivationFields(t *testing.T, raw []byte) {
	t.Helper()
	for line := range strings.SplitSeq(string(raw), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok || len(value) > 80 {
			continue
		}
		switch key {
		case "StartLimitIntervalUSec", "StartLimitBurst", "OOMPolicy", "SendSIGKILL", "KillSignal", "RestartKillSignal", "FinalKillSignal", "SendSIGHUP", "RemainAfterExit", "TimeoutStopUSec", "SuccessExitStatus", "RestartPreventExitStatus", "RestartForceExitStatus", "Restart", "RestartUSec", "KillMode", "User", "Group", "Delegate", "Type", "NotifyAccess", "ActiveState", "SubState", "UnitFileState",
			"ExecMainCode", "ExecMainStatus", "Result", "NRestarts", "Job", "JobType", "Id", "Unit", "ControlPID", "MainPID", "ControlGroup", "InvocationID", "State", "StateChangeTimestampMonotonic", "ExecMainStartTimestampMonotonic":
			t.Logf("%s=%q", key, value)
		}
	}
}
