package installer

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/nodeclient"
)

const NodeServiceName = "shapebox-node.service"
const NodeUnitPath = "/etc/systemd/system/shapebox-node.service"
const NodeReleaseRoot = "/opt/shapebox-node/releases"
const NodeConfigPath = "/etc/shapebox-node/node.json"

type ServiceState struct {
	ActiveState   string `json:"active_state"`
	SubState      string `json:"sub_state"`
	FragmentPath  string `json:"fragment_path"`
	LoadState     string `json:"load_state"`
	UnitFileState string `json:"unit_file_state"`
	DropInPaths   string `json:"drop_in_paths"`
	MainPID       int    `json:"main_pid"`
}
type ServiceRunner interface {
	VerifyUnit(context.Context, string) error
	DaemonReload(context.Context) error
	Enable(context.Context, string) error
	Start(context.Context, string) error
	Inspect(context.Context, string) (ServiceState, error)
}
type SystemdRunner struct{}

func NodeUnit(p ApplyPlan) ([]byte, error) {
	if p.Version != 2 || !validDigest(p.Agent.SHA256) || !safeUnitPath(p.Config.DataDir) {
		return nil, errors.New("invalid unit inputs")
	}
	unit := `[Unit]
Description=Shapebox inventory node agent
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
Type=simple
User=root
Group=root
ExecStart=/opt/shapebox-node/releases/AGENT_SHA/node-agent run --ensure-enrolled --config /etc/shapebox-node/node.json
Restart=on-failure
RestartSec=10s
SuccessExitStatus=REVOKED_EXIT
RestartPreventExitStatus=REVOKED_EXIT
TimeoutStopSec=30s
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
` + nodeUnitOpenat2Note + `
NoExecPaths=/ DATA_PATH/node-agent /tmp /var/tmp -/dev/shm -/dev/hugepages -/dev/mqueue
ExecPaths=/opt/shapebox-node/releases/AGENT_SHA/node-agent
BindReadOnlyPaths=/opt/shapebox-node/releases/AGENT_SHA/node-agent
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
CapabilityBoundingSet=
AmbientCapabilities=
ReadWritePaths=DATA_PATH/node-agent

[Install]
WantedBy=multi-user.target
`
	// A revoked node agent exits with RevokedExitStatus: neither a failure
	// nor a restart (nodeclient/revocation.go).
	unit = strings.ReplaceAll(unit, "REVOKED_EXIT", strconv.Itoa(nodeclient.RevokedExitStatus))
	unit = strings.ReplaceAll(unit, "AGENT_SHA", p.Agent.SHA256)
	unit = strings.ReplaceAll(unit, "DATA_PATH", p.Config.DataDir)
	return []byte(unit), nil
}

// Command output is bounded and never included in errors, which can reach logs.
type boundedCommandOutput struct{ bytes.Buffer }

func (b *boundedCommandOutput) Write(p []byte) (int, error) {
	if b.Len()+len(p) > 16384 {
		return 0, errors.New("service output exceeds bound")
	}
	return b.Buffer.Write(p)
}
func serviceCommand(ctx context.Context, binary string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, binary, args...)
	command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C", "SYSTEMD_PAGER=cat"}
	command.WaitDelay = time.Second
	var out boundedCommandOutput
	command.Stdout = &out
	command.Stderr = &out
	if err := command.Run(); err != nil {
		return nil, errors.New("bounded systemd command failed")
	}
	return out.Bytes(), nil
}
func (SystemdRunner) VerifyUnit(ctx context.Context, path string) error {
	if path != NodeUnitPath {
		return errors.New("unexpected unit path")
	}
	_, err := serviceCommand(ctx, "/usr/bin/systemd-analyze", "verify", path)
	return err
}
func (SystemdRunner) DaemonReload(ctx context.Context) error {
	_, err := serviceCommand(ctx, "/usr/bin/systemctl", "daemon-reload")
	return err
}
func (SystemdRunner) Enable(ctx context.Context, unit string) error {
	if unit != NodeServiceName {
		return errors.New("unexpected service")
	}
	_, err := serviceCommand(ctx, "/usr/bin/systemctl", "enable", unit)
	return err
}
func (SystemdRunner) Start(ctx context.Context, unit string) error {
	if unit != NodeServiceName {
		return errors.New("unexpected service")
	}
	_, err := serviceCommand(ctx, "/usr/bin/systemctl", "start", unit)
	return err
}
func (SystemdRunner) Inspect(ctx context.Context, unit string) (ServiceState, error) {
	if unit != NodeServiceName {
		return ServiceState{}, errors.New("unexpected service")
	}
	b, err := serviceCommand(ctx, "/usr/bin/systemctl", "show", unit, "--no-pager", "--property=LoadState,ActiveState,SubState,FragmentPath,UnitFileState,MainPID,DropInPaths")
	if err != nil {
		return ServiceState{}, err
	}
	return parseServiceState(b)
}
func parseServiceState(b []byte) (ServiceState, error) {
	var s ServiceState
	m := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return s, errors.New("invalid service observation")
		}
		if _, ok = m[k]; ok {
			return s, errors.New("duplicate service observation")
		}
		m[k] = v
	}
	for _, key := range []string{"LoadState", "ActiveState", "SubState", "FragmentPath", "UnitFileState", "MainPID", "DropInPaths"} {
		if _, ok := m[key]; !ok {
			return s, errors.New("incomplete service observation")
		}
	}
	if len(m) != 7 {
		return s, errors.New("unknown service observation")
	}
	pid, err := strconv.Atoi(m["MainPID"])
	if err != nil || pid < 0 {
		return s, errors.New("invalid service pid")
	}
	s = ServiceState{ActiveState: m["ActiveState"], SubState: m["SubState"], FragmentPath: m["FragmentPath"], LoadState: m["LoadState"], UnitFileState: m["UnitFileState"], MainPID: pid, DropInPaths: m["DropInPaths"]}
	return s, nil
}

func safeUnitPath(path string) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return false
	}
	for _, c := range path {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("/_.-", c)) {
			return false
		}
	}
	return true
}

// nodeUnitOpenat2Note stands where this unit had RestrictSUIDSGID=yes
// (INS-42). systemd implements RestrictSUIDSGID= with a seccomp filter that
// cannot read openat2's struct open_how, so it answers every openat2 with
// ENOSYS, and since SEC-86 the agent opens its lock, journals and state
// records only with openat2 (nodeclient/journal_beneath_linux.go): under the
// setting the agent cannot start. There is deliberately no openat fallback.
// The split-service node unit (serviceinstall) drops the setting for the same
// reason.
//
// This unit runs the agent as UID 0 with an empty capability bounding set
// and NoNewPrivileges=yes. That is not a confinement boundary: systemd trusts
// UID 0 on its private socket whatever its capabilities, so code running as
// this agent can ask systemd to start a unit with UID 0 and full
// capabilities, without executing anything (INS-44). A compromised inventory
// agent is effectively root on the host. Everything below only narrows the
// set-ID path RestrictSUIDSGID= used to close; it is defence in depth, not a
// sandbox:
//   - by path: preflight and apply refuse a DATA that is not root-owned with
//     mode exactly 0700 (dataBoundary), and the private /tmp and /var/tmp are
//     below a root 0700 directory;
//   - through a descriptor the agent passes out: NoExecPaths= (/ plus the
//     separate mounts "/" alone does not reach: the state directory, /tmp,
//     /var/tmp and the API mounts in the private /dev) makes every writable
//     mount noexec, which the real-systemd test asserts. Independently, where
//     SELinux is not in use (Ubuntu's default is AppArmor), NoNewPrivileges=yes
//     makes systemd mount the namespace nosuid, and the kernel ignores set-ID
//     bits on another mount namespace's mounts. ExecPaths= keeps the agent's
//     own (static) binary executable; its run command executes nothing else.
//     ExecPaths= alone makes a read-write bind mount of that file, and the
//     agent owns the root 0555 binary: it could chmod it, re-execute itself
//     from a memfd and rewrite the release binary for the next restart.
//     BindReadOnlyPaths= on the same file keeps it executable and read-only
//     (chmod and write get EROFS).
const nodeUnitOpenat2Note = `# RestrictSUIDSGID= is deliberately absent (INS-42): systemd enforces it with
# a seccomp filter that fails every openat2() with ENOSYS, and the agent opens
# its state only with openat2 (SEC-86). The agent runs as root, so it could
# make a set-user-ID-root file: NoExecPaths= (/ and each writable mount) with
# ExecPaths= for its own binary keeps any file it writes from being executed,
# by the agent or by another process it hands a descriptor to, and the
# installer keeps DATA root 0700.`
