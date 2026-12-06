package serviceinstall

import (
	"strconv"
	"strings"

	"github.com/ccycv/agents-cloud/internal/nodeclient"
)

func renderUnits(p Plan) (string, string) {
	binary := releaseRoot + "/releases/" + p.Agent.SHA256 + "/node-agent"
	node := `[Unit]
Description=Agents Cloud unprivileged inventory agent
After=network-online.target agents-cloud-helper.service
Wants=network-online.target
Requires=agents-cloud-helper.service
StartLimitIntervalSec=300
StartLimitBurst=5
[Service]
Type=simple
User=61002
Group=61002
ExecStart=BINARY run --ensure-enrolled --config /run/credentials/agents-cloud-node.service/node.json
LoadCredential=node.json:/etc/agents-cloud-services/node.json
LoadCredential=ticket:/etc/agents-cloud-services/ticket
LoadCredential=server-ca.pem:/etc/agents-cloud-services/server-ca.pem
LoadCredential=node-ca.pem:/etc/agents-cloud-services/node-ca.pem
BindPaths=STATE:/var/lib/agents-cloud-node
ReadWritePaths=/var/lib/agents-cloud-node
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
[Install]
WantedBy=multi-user.target
`
	// OOMPolicy=continue (INS-37, owner decision U4): every microVM runs in
	// a leaf below this unit, and systemd counts the unit cgroup's
	// hierarchical memory.events oom_kill. With stop, one guest's OOM kill
	// would stop the unit and, with the default KillMode, every co-tenant.
	// systemd 243+ already defaults a Delegate= unit to continue; the
	// explicit line keeps that independent of Delegate= and of the host's
	// DefaultOOMPolicy=. It does not cover an OOM kill of the helper's main
	// process: that exit is still a failure, stops the unit and restarts it.
	helper := `[Unit]
Description=Agents Cloud privileged local helper
After=local-fs.target
StartLimitIntervalSec=300
StartLimitBurst=5
[Service]
Type=notify
NotifyAccess=main
Delegate=cpu memory pids
User=root
Group=61002
ExecStart=BINARY helper --config /etc/agents-cloud-services/helper.json
RuntimeDirectory=agents-cloud-helper
RuntimeDirectoryMode=0750
UMask=0077
Restart=on-failure
RestartSec=10s
TimeoutStopSec=40s
OOMPolicy=continue
[Install]
WantedBy=multi-user.target
`
	if p.Forwarding != nil {
		helper = strings.Replace(helper, "After=local-fs.target", "After=local-fs.target "+networkUnitName+"\nRequires="+networkUnitName, 1)
	}
	if p.Publication != nil {
		node = strings.Replace(node, "LoadCredential=node-ca.pem:/etc/agents-cloud-services/node-ca.pem", "LoadCredential=node-ca.pem:/etc/agents-cloud-services/node-ca.pem\nLoadCredential=publication-backend.json:/etc/agents-cloud-services/publication-backend.json\nLoadCredential=publication-credentials.json:/etc/agents-cloud-services/publication-credentials.json", 1)
	}
	if limit, ok := helperMemoryLimit(p); ok {
		// Same bytes as before OOMPolicy=continue became the default, so
		// opted-in plans made earlier still validate.
		helper = strings.Replace(helper, "TimeoutStopSec=40s\n", "TimeoutStopSec=40s\nMemoryMax="+strconv.FormatUint(limit, 10)+"\n", 1)
	}
	if p.Config.ResourcePolicy != nil {
		node = strings.Replace(node, "MemoryDenyWriteExecute=yes", "MemoryDenyWriteExecute=yes\nMemoryMax="+strconv.FormatUint(p.Config.ResourcePolicy.Node.MemoryMaxBytes, 10)+"\nMemorySwapMax=0", 1)
	}
	// A revoked node agent exits with RevokedExitStatus: neither a failure
	// nor a restart (nodeclient/revocation.go).
	node = strings.ReplaceAll(node, "REVOKED_EXIT", strconv.Itoa(nodeclient.RevokedExitStatus))
	node = strings.ReplaceAll(node, "BINARY", binary)
	node = strings.ReplaceAll(node, "STATE", p.Config.Installer.DataDir+"/service-agent")
	return node, strings.ReplaceAll(helper, "BINARY", binary)
}

// helperMemoryLimit is the opted-in helper unit MemoryMax (INS-04): the
// helper reserve plus the runtime budget, exactly the helper branch the
// resource envelope requires (H + R). Every microVM runs below the helper
// unit, so this bounds the whole delegated tree in the kernel.
func helperMemoryLimit(p Plan) (uint64, bool) {
	if !p.Config.HelperMemoryLimit || p.Config.ResourcePolicy == nil {
		return 0, false
	}
	h := p.Config.ResourcePolicy.Host
	limit := h.HelperReserveBytes + h.RuntimeBudgetBytes
	if h.HelperReserveBytes == 0 || h.RuntimeBudgetBytes == 0 || limit < h.HelperReserveBytes {
		return 0, false
	}
	return limit, true
}
