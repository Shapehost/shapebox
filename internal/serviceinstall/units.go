package serviceinstall

import (
	"strconv"
	"strings"

	"github.com/shapehost/shapebox/internal/nodeclient"
)

func renderUnits(p Plan) (string, string) {
	binary := releaseRoot + "/releases/" + p.Agent.SHA256 + "/node-agent"
	node := `[Unit]
Description=Shapebox unprivileged inventory agent
After=network-online.target shapebox-helper.service
Wants=network-online.target
Requires=shapebox-helper.service
StartLimitIntervalSec=300
StartLimitBurst=5
[Service]
Type=simple
User=61002
Group=61002
ExecStart=BINARY run --ensure-enrolled --config /run/credentials/shapebox-node.service/node.json
LoadCredential=node.json:/etc/shapebox-services/node.json
LoadCredential=ticket:/etc/shapebox-services/ticket
LoadCredential=server-ca.pem:/etc/shapebox-services/server-ca.pem
LoadCredential=node-ca.pem:/etc/shapebox-services/node-ca.pem
BindPaths=STATE:/var/lib/shapebox-node
ReadWritePaths=/var/lib/shapebox-node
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
ProtectControlGroups=yes` + nodeUnitRunLines + `
` + nodeUnitOpenat2Note + `
NoExecPaths=/ /var/lib/shapebox-node /tmp /var/tmp -/dev/shm -/dev/hugepages -/dev/mqueue
ExecPaths=BINARY
BindReadOnlyPaths=BINARY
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
Description=Shapebox privileged local helper
After=local-fs.target
StartLimitIntervalSec=300
StartLimitBurst=5
[Service]
Type=notify
NotifyAccess=main
Delegate=cpu memory pids
User=root
Group=61002
ExecStart=BINARY helper --config /etc/shapebox-services/helper.json
RuntimeDirectory=shapebox-helper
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
		node = strings.Replace(node, "LoadCredential=node-ca.pem:/etc/shapebox-services/node-ca.pem", "LoadCredential=node-ca.pem:/etc/shapebox-services/node-ca.pem\nLoadCredential=publication-backend.json:/etc/shapebox-services/publication-backend.json\nLoadCredential=publication-credentials.json:/etc/shapebox-services/publication-credentials.json", 1)
		if p.Publication.CA != nil {
			const cred = "LoadCredential=publication-credentials.json:/etc/shapebox-services/publication-credentials.json"
			node = strings.Replace(node, cred, cred+"\nLoadCredential=publication-ca.pem:"+publicationCAPath, 1)
		}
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

// nodeUnitOpenat2Note stands where the node unit had RestrictSUIDSGID=yes
// (INS-42). systemd implements RestrictSUIDSGID= with a seccomp filter that
// inspects the mode argument of chmod, mkdir, mknod, open, openat and creat
// (and their variants) but cannot read openat2's struct open_how, so it
// answers every openat2 with ENOSYS. Since SEC-86 the agent opens its lock,
// journals and state records only with openat2
// (nodeclient/journal_beneath_linux.go), and refuses without it; under the
// setting it restart-looped on every supported host. There is deliberately no
// openat fallback: it would drop the RESOLVE_BENEATH and RESOLVE_NO_SYMLINKS
// guarantees SEC-86 and SEC-90 rely on.
//
// Without the setting the agent can make a file set-user-ID, but only for
// its own UID/GID 61002 (no capabilities; without CAP_FSETID the kernel
// clears a foreign set-group-ID bit). Layers that keep such a file from
// giving anyone that ID:
//   - by path: the state directory is below DATA, which service-apply keeps
//     root 0700, and the private /tmp and /var/tmp are below a root 0700
//     directory;
//   - through a descriptor the agent passes out: NoExecPaths= (/ plus the
//     separate mounts "/" alone does not reach: the state directory, /tmp,
//     /var/tmp and the API mounts PrivateDevices= binds into the private
//     /dev) makes every writable mount noexec, which the real-systemd test
//     asserts. Independently, where SELinux is not in use (Ubuntu's default
//     is AppArmor), NoNewPrivileges=yes makes systemd mount the namespace
//     nosuid, and the kernel ignores set-ID bits on another mount
//     namespace's mounts. ExecPaths= keeps the agent's own binary
//     executable; alone it makes a read-write bind mount of that file, so
//     BindReadOnlyPaths= on the same file keeps it read-only (the root 0555
//     binary is not UID 61002's to change in any case; the removed root
//     inventory-agent unit needed this). The agent's run command
//     executes nothing else, and the release binary is static
//     (CGO_ENABLED=0), so it needs no loader from a noexec mount.
//
// TestNodeAgentUnitsAllowOpenat2, TestNodeAgentUnitsKeepOtherHardening and
// the real-systemd tests in unit_openat2_systemd_linux_test.go keep this.
const nodeUnitOpenat2Note = `# RestrictSUIDSGID= is deliberately absent (INS-42): systemd enforces it with
# a seccomp filter that fails every openat2() with ENOSYS, and the agent opens
# its state only with openat2 (SEC-86). Without it the agent can still set the
# set-user/group-ID bits, but only for its own UID/GID 61002, never root's.
# NoExecPaths= (/ and each writable mount) with ExecPaths= for the agent's own
# binary keeps any file the agent writes from being executed, by the agent or
# by another process it hands a descriptor to.`

// nodeUnitRunLines follow ProtectControlGroups=yes (INS-45).
// ProtectKernelTunables= and ProtectControlGroups= imply MountAPIVFS=, and
// with it systemd leaves /run (and /run/lock below it) read-write in the
// unit's namespace even under ProtectSystem=strict (measured on systemd 255
// and 257; MountAPIVFS=no does not override the implication). As UID 61002
// the agent could then write wherever 61002 may write below /run, such as the
// world-writable /run/lock. ReadOnlyPaths=/run makes all of /run read-only,
// recursively. The agent writes nothing there: its state is below
// /var/lib/shapebox-node, its credentials directory is read-only anyway and a
// connect() to the helper's socket below /run/shapebox-helper works on a
// read-only mount. TestNodeUnitRunIsReadOnly checks all three under a real
// systemd.
const nodeUnitRunLines = `
# ReadOnlyPaths=/run (INS-45): ProtectKernelTunables= and ProtectControlGroups=
# imply MountAPIVFS=, which keeps /run writable under ProtectSystem=strict.
ReadOnlyPaths=/run`
