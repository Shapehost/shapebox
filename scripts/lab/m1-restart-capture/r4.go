package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/shapehost/shapebox/scripts/lab/m1review"
)

const (
	r4Node            = "shapebox-node.service"
	r4Helper          = "shapebox-helper.service"
	stoppedProperties = "Id,LoadState,ActiveState,SubState,MainPID,NRestarts,DropInPaths,FragmentPath,NeedDaemonReload"
)

type r4Receipt struct {
	Metadata m1review.Metadata
	Helper   m1review.ShowRead
}

func stoppedNode(raw string) bool {
	if len(raw) > 1024 || !strings.HasSuffix(raw, "\n") {
		return false
	}
	fields := map[string]string{}
	for line := range strings.SplitSeq(strings.TrimSuffix(raw, "\n"), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if _, seen := fields[key]; !ok || seen {
			return false
		}
		fields[key] = value
	}
	dropIns, present := fields["DropInPaths"]
	return len(fields) == strings.Count(stoppedProperties, ",")+1 && present && dropIns == "" &&
		fields["Id"] == r4Node && fields["LoadState"] == "loaded" &&
		fields["FragmentPath"] == "/etc/systemd/system/"+r4Node && fields["NeedDaemonReload"] == "no" &&
		fields["MainPID"] == "0" && fields["NRestarts"] == "0" &&
		((fields["ActiveState"] == "inactive" && fields["SubState"] == "dead") ||
			(fields["ActiveState"] == "failed" && fields["SubState"] == "failed"))
}

// Only inspect installed paths. A stopped service has neither a live
// credential directory nor a running process whose bind mount can be read.
// The offline reviewer checks these paths and unit hashes against the plan.
func r4Metadata(o observation, root, data string, show func(string, string) ([]byte, error),
	marker func(string, m1review.Target) (m1review.Marker, error), now func() time.Duration) (r4Receipt, error) {
	var empty r4Receipt
	t := o.target
	t.NodeConfig, t.HelperConfig = nodeConfig, helperConfig
	t.HostState, t.BoundState = data+"/service-agent", bound
	var config bytes.Buffer
	if installedFile(root+"/etc/shapebox-services/node.json", "", 0600, 65536, &config) != nil {
		return empty, refused
	}
	nodeID, err := configuredNode(config.Bytes())
	if err != nil {
		return empty, refused
	}
	t.NodeID = nodeID
	raw, err := show(r4Helper, m1review.RunningProperties)
	if err != nil {
		return empty, refused
	}
	running, err := m1review.ParseRunningUnit(string(raw), 0, r4Helper)
	if err != nil {
		return empty, refused
	}
	binary := sha256.New()
	if installedFile(root+t.Binary, root+"/proc/"+strconv.Itoa(running.PID)+"/exe", 0555, 512<<20, binary) != nil ||
		fmt.Sprintf("%x", binary.Sum(nil)) != t.AgentSHA256 {
		return empty, refused
	}
	raw, err = show(r4Node, stoppedProperties)
	if err != nil || !stoppedNode(string(raw)) {
		return empty, refused
	}
	for name, u := range map[string]*m1review.Unit{r4Node: &t.Node, r4Helper: &t.Helper} {
		digest := sha256.New()
		if installedFile(root+"/etc/systemd/system/"+name, "", 0644, 65536, digest) != nil {
			return empty, refused
		}
		*u = m1review.Unit{Name: name, NoDropIns: true, SHA256: fmt.Sprintf("%x", digest.Sum(nil))}
	}
	raw, err = show(r4Helper, m1review.ShowProperties)
	helper := m1review.ShowRead{At: now(), Raw: string(raw)}
	if err != nil || !m1review.HelperRunning(helper.Raw, helper.RC, helper.At) ||
		!strings.Contains("\n"+helper.Raw, "\nMainPID="+strconv.Itoa(running.PID)+"\n") ||
		!strings.Contains("\n"+helper.Raw, "\nNRestarts=0\n") {
		return empty, refused
	}
	m, err := marker(data, t)
	at := now()
	if err != nil || at < helper.At {
		return empty, refused
	}
	metadata := m1review.Metadata{At: at, Target: t, Marker: m, Recovery: m1review.RecoveryObservation{
		Pins: o.recovery, WorkspaceInode: o.workspaceInode,
	}}
	return r4Receipt{Metadata: metadata, Helper: helper}, nil
}
