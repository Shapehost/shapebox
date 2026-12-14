// Command release-plan-review is the offline Go half of release_n_lab02_install_v4.py.
// Its only input is the reviewer's private stdin. Never load a target path here.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/scripts/lab/internal/recoveryreview"
)

type request struct {
	Recovery *recoveryreview.Pins  `json:"recovery,omitempty"`
	Plan     []byte                `json:"plan"`
	Config   serviceinstall.Config `json:"config"`
	Snapshot installer.Snapshot    `json:"snapshot"`
	Pins     map[string]string     `json:"pins"`
}

// node service-plan observes the host again. Only the time and available
// resource counters can move between the two passed same-boot observations.
func sameHost(before installer.Snapshot, p serviceinstall.Plan) bool {
	s, c := p.Snapshot, p.Config.Installer
	if s.ObservedAt.Location() != time.UTC || p.CreatedAt.Location() != time.UTC ||
		s.ObservedAt.Before(before.ObservedAt) || p.CreatedAt.Before(s.ObservedAt) ||
		s.MemoryAvailableBytes < c.MinMemoryBytes || s.MemoryAvailableBytes > s.MemoryTotalBytes ||
		s.MemoryAvailableBytes%1024 != 0 || s.DiskAvailableBytes < c.MinDiskBytes {
		return false
	}
	before.ObservedAt = s.ObservedAt
	before.MemoryAvailableBytes = s.MemoryAvailableBytes
	before.DiskAvailableBytes = s.DiskAvailableBytes
	if f := p.Forwarding; f != nil && (f.Before.BootID != s.BootID || f.Before.Kernel != s.Kernel || !completeIPv4(f.Before)) {
		return false
	}
	return reflect.DeepEqual(before, s)
}

// procForwarding.Observe requires both values in every IPv4 conf directory.
// ValidatePlan already checks the global aliases, keys and value ranges.
// Some netdevs have no IPv4 directory and appear only in Interfaces.
func completeIPv4(s serviceinstall.ForwardingSnapshot) bool {
	for key := range s.Values {
		name, _, ok := strings.Cut(key, "/")
		if !ok {
			continue // ip_forward
		}
		if _, ok := s.Values[name+"/forwarding"]; !ok {
			return false
		}
		if _, ok := s.Values[name+"/accept_redirects"]; !ok {
			return false
		}
	}
	return true
}

func verify(r request) string {
	var p serviceinstall.Plan
	if len(r.Plan) > 16384 || json.Unmarshal(r.Plan, &p) != nil ||
		p.Config.Publication != nil || p.Publication != nil {
		return ""
	}
	// Match WritePlan byte for byte, including the final newline. This also
	// rejects duplicate keys, alternate spellings and ignored unknown fields.
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil || !bytes.Equal(append(b, '\n'), r.Plan) || serviceinstall.ValidatePlan(p) != nil {
		return ""
	}
	if !reflect.DeepEqual(r.Config, p.Config) || !sameHost(r.Snapshot, p) || !recoveryreview.Matches(p, r.Recovery) ||
		!p.AutomaticQualification || !p.Config.Installer.EnableService ||
		len(p.Config.Installer.Artifacts) != 1 || p.Config.Installer.Artifacts[0] != p.Agent ||
		p.RuntimeTrust == nil || p.SmokeProfile == nil {
		return ""
	}
	for _, v := range []struct {
		pin       serviceinstall.Pin
		file, key string
	}{
		{p.NodeConfig, "node.json", "node_sha256"},
		{p.HelperPreflight, "preflight.json", "preflight_sha256"},
		{*p.RuntimeTrust, "runtime-trust.json", "runtime_trust_sha256"},
		{*p.SmokeProfile, "smoke-profile.json", "smoke_profile_sha256"},
		{p.ServerCA, "server-ca.pem", "server_ca_sha256"},
		{p.NodeCA, "node-ca.pem", "node_ca_sha256"},
	} {
		if v.pin.Path != "/etc/shapebox-input/"+v.file || v.pin.SHA256 != r.Pins[v.key] {
			return ""
		}
	}
	return p.Digest
}

func main() {
	var r request
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 65537))
	if len(os.Args) != 1 || err != nil || len(raw) > 65536 || json.Unmarshal(raw, &r) != nil {
		os.Exit(2)
	}
	digest := verify(r)
	if digest == "" {
		os.Exit(2)
	}
	fmt.Println(digest)
}
