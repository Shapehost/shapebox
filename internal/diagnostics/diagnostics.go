// Package diagnostics builds redacted operator bundles. Everything is
// default-deny: configuration strings are emitted only when allow-listed,
// kernel settings come from a fixed allow-list, and callers must never place
// raw errors, payloads, tenant identifiers or credentials in a bundle.
package diagnostics

import (
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/metrics"
)

// Format identifies the bundle schema.
const Format = "agents-cloud-diagnostics/v1"

// Redacted replaces every non-allow-listed, non-empty configuration value.
const Redacted = "[redacted]"

// Header is common to every bundle.
type Header struct {
	Format      string        `json:"format"`
	Component   string        `json:"component"`
	GeneratedAt time.Time     `json:"generated_at"`
	Build       metrics.Build `json:"build"`
	NumCPU      int           `json:"num_cpu"`
}

// NewHeader describes the running binary.
func NewHeader(component string, now time.Time) Header {
	return Header{Format: Format, Component: component, GeneratedAt: now.UTC(), Build: metrics.ReadBuild(), NumCPU: runtime.NumCPU()}
}

// Redact renders a configuration struct using its JSON field names. String
// values appear only when their dotted path is in allow; booleans and numbers
// appear as-is because they cannot carry paths or credentials; every other
// non-empty value (strings, slices, maps, interfaces) becomes Redacted. New
// configuration fields are therefore redacted until explicitly allowed.
func Redact(v any, allow map[string]bool) any {
	return redactValue(reflect.ValueOf(v), "", allow)
}

func redactValue(v reflect.Value, path string, allow map[string]bool) any {
	if !v.IsValid() {
		return nil
	}
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if v.IsNil() {
			return nil
		}
		if v.Kind() == reflect.Interface {
			return Redacted
		}
		return redactValue(v.Elem(), path, allow)
	case reflect.Struct:
		out := map[string]any{}
		t := v.Type()
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			if !f.IsExported() {
				continue
			}
			name := f.Name
			if tag, ok := f.Tag.Lookup("json"); ok {
				tagName := strings.Split(tag, ",")[0]
				if tagName == "-" {
					continue
				}
				if tagName != "" {
					name = tagName
				}
			}
			child := name
			if path != "" {
				child = path + "." + name
			}
			out[name] = redactValue(v.Field(i), child, allow)
		}
		return out
	case reflect.String:
		if v.Len() == 0 {
			return ""
		}
		if allow[path] {
			return v.String()
		}
		return Redacted
	case reflect.Bool:
		return v.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return v.Int()
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return v.Uint()
	case reflect.Float32, reflect.Float64:
		return v.Float()
	default:
		if v.IsZero() || ((v.Kind() == reflect.Slice || v.Kind() == reflect.Map) && v.Len() == 0) {
			return nil
		}
		return Redacted
	}
}

// KernelKeys is the fixed allow-list of sysctl keys a bundle may contain.
var KernelKeys = []string{
	"kernel.osrelease", "kernel.pid_max", "kernel.threads-max",
	"kernel.unprivileged_userns_clone", "kernel.apparmor_restrict_unprivileged_userns",
	"vm.overcommit_memory", "vm.swappiness", "vm.max_map_count",
	"net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding", "net.ipv6.conf.all.disable_ipv6",
	"net.bridge.bridge-nf-call-iptables", "fs.file-max", "fs.inotify.max_user_instances",
	// Host conntrack capacity, for sizing per-guest max_connections.
	"net.netfilter.nf_conntrack_max",
}

var kernelValue = regexp.MustCompile(`^[ -~]{1,128}$`)

// KernelSettings reads KernelKeys below root (normally /proc/sys). Missing,
// non-regular, oversized or non-printable entries are omitted. It returns nil
// when root is absent (for example on macOS).
func KernelSettings(root string) map[string]string {
	if info, err := os.Stat(root); err != nil || !info.IsDir() {
		return nil
	}
	out := map[string]string{}
	for _, key := range KernelKeys {
		// No allow-listed key contains a literal dot inside one path segment.
		path := filepath.Join(root, filepath.FromSlash(strings.ReplaceAll(key, ".", "/")))
		value, ok := readSetting(path)
		if ok {
			out[key] = value
		}
	}
	return out
}

func readSetting(path string) (string, bool) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", false
	}
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 257))
	if err != nil || len(raw) > 256 {
		return "", false
	}
	value := strings.Join(strings.Fields(string(raw)), " ")
	if !kernelValue.MatchString(value) {
		return "", false
	}
	return value, true
}

var versionToken = regexp.MustCompile(`^[0-9]+(\.[0-9]+){0,3}`)

// BoundedVersion extracts a leading numeric version (e.g. "16.4") or "unknown".
func BoundedVersion(raw string) string {
	if v := versionToken.FindString(strings.TrimSpace(raw)); v != "" {
		return v
	}
	return "unknown"
}

// ControlPlaneConfigAllow lists control-plane configuration strings that may
// appear verbatim: listener addresses and the closed publication scope enum.
// Origins, issuers, client IDs, backend identities and all paths stay redacted.
var ControlPlaneConfigAllow = map[string]bool{
	"listen":                    true,
	"preview.listen":            true,
	"metrics.listen":            true,
	"publication_backend_scope": true,
}

// NodeConfigAllow lists node-agent configuration strings that may appear
// verbatim. Server URL, expected identity and all paths stay redacted.
var NodeConfigAllow = map[string]bool{
	"metrics_listen": true,
}
