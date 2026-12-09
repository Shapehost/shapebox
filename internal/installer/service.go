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

const NodeServiceName = "agents-cloud-node.service"
const NodeUnitPath = "/etc/systemd/system/agents-cloud-node.service"
const NodeReleaseRoot = "/opt/agents-cloud-node/releases"
const NodeConfigPath = "/etc/agents-cloud-node/node.json"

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
Description=Agents Cloud inventory node agent
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
Type=simple
User=root
Group=root
ExecStart=/opt/agents-cloud-node/releases/AGENT_SHA/node-agent run --ensure-enrolled --config /etc/agents-cloud-node/node.json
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
RestrictSUIDSGID=yes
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
