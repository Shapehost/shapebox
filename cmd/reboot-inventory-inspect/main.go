//go:build linux

// reboot-inventory-inspect is a read-only diagnostic, not a recovery authority.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"golang.org/x/sys/unix"
)

type report struct {
	Version                    int    `json:"version"`
	Scope                      string `json:"scope"`
	Status                     string `json:"status"`
	RequestSHA256              string `json:"request_sha256,omitempty"`
	RegistrationSHA256         string `json:"registration_sha256,omitempty"`
	RegistrationArtifactSHA256 string `json:"registration_artifact_sha256,omitempty"`
	GraphArtifactSHA256        string `json:"graph_artifact_sha256,omitempty"`
	GraphSHA256                string `json:"graph_sha256,omitempty"`
	Reason                     string `json:"reason,omitempty"`
	Path                       string `json:"path,omitempty"`
	Nodes                      int    `json:"nodes,omitempty"`
	Owners                     int    `json:"owners,omitempty"`
}

func main() { os.Exit(run(os.Args[1:], os.Stdout)) }
func run(args []string, out io.Writer) int {
	r := report{Version: 1, Scope: "read_only_inventory_diagnostic", Status: "refused"}
	code := 1
	defer func() { _ = json.NewEncoder(out).Encode(r) }()
	fs := flag.NewFlagSet("reboot-inventory-inspect", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	input := fs.String("request", "", "protected request JSON")
	pin := fs.String("request-sha256", "", "exact request SHA256")
	registrationOutput := fs.String("registration-output", "", "exclusive private admin registration input")
	currentFile := fs.String("current-observation", "", "protected original-node helper observation")
	currentPin := fs.String("current-observation-sha256", "", "exact observation bytes SHA256")
	registrationID := fs.String("registration-id", "", "stable registration identity")
	graphOutput := fs.String("graph-output", "", "exclusive protected canonical graph artifact")
	deadline := fs.Duration("deadline", 120*time.Second, "bounded inspection deadline")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *deadline < time.Second || *deadline > 10*time.Minute || len(*pin) != 64 || strings.ToLower(*pin) != *pin {
		r.Reason = "invalid_arguments"
		return code
	}
	if _, e := hex.DecodeString(*pin); e != nil {
		r.Reason = "invalid_arguments"
		return code
	}
	if os.Geteuid() != 0 {
		r.Reason = "root_required"
		return code
	}
	raw, e := readRequest(*input)
	if e != nil {
		r.Reason = "unsafe_request"
		return code
	}
	hash := sha256.Sum256(raw)
	if hex.EncodeToString(hash[:]) != *pin {
		r.Reason = "request_pin_mismatch"
		return code
	}
	r.RequestSHA256 = *pin
	var q hostruntime.RecoveryInventoryRequest
	if strictJSON(raw, &q) != nil {
		r.Reason = "invalid_request_schema"
		return code
	}
	ctx, cancel := context.WithTimeout(context.Background(), *deadline)
	defer cancel()
	type outcome struct {
		graph hostruntime.RecoveryGraph
		err   error
	}
	done := make(chan outcome, 1)
	go func() { g, e := hostruntime.InspectRecoveryInventory(ctx, q); done <- outcome{g, e} }()
	select {
	case <-ctx.Done():
		r.Reason = "deadline_exceeded"
		return 124
	case result := <-done:
		if result.err != nil {
			var refusal *hostruntime.RecoveryInventoryRefusal
			var version *hostruntime.RebootVersionRefusal
			switch {
			case errors.As(result.err, &refusal):
				r.Reason = refusal.Reason
				r.Path = refusal.Path
			case errors.As(result.err, &version):
				r.Reason = version.Reason
			case errors.Is(result.err, hostruntime.ErrInvalid):
				r.Reason = "invalid_binding"
			case errors.Is(result.err, hostruntime.ErrBusy):
				r.Reason = "busy"
			default:
				r.Reason = "inventory_refused"
			}
			return code
		}
		if *registrationOutput != "" {
			currentRaw, e := readRequest(*currentFile)
			if e != nil {
				r.Reason = "unsafe_current_observation"
				return code
			}
			pin := sha256.Sum256(currentRaw)
			var current hostruntime.GenerationObservation
			if hex.EncodeToString(pin[:]) != *currentPin || strictJSON(currentRaw, &current) != nil || !current.Valid() {
				r.Reason = "invalid_current_observation"
				return code
			}
			now := time.Now().UTC()
			registration := hostruntime.RecoveryRootRegistration{Version: result.graph.Version, GenerationWorkspaceRole: result.graph.GenerationWorkspaceRole, RegistrationID: *registrationID, NodeID: q.NodeID, OldGeneration: q.OldGeneration, CurrentGeneration: current.Generation, CurrentGenerationSHA256: current.SHA256, Root: q.Root, RootDescriptorSHA256: q.Root.SHA256(), GraphSHA256: result.graph.SHA256(), IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute)}
			oldRaw, _ := json.Marshal(q.OldGeneration)
			oldHash := sha256.Sum256(oldRaw)
			registration.OldGenerationSHA256 = hex.EncodeToString(oldHash[:])
			if !registration.ValidFor(result.graph) {
				r.Reason = "invalid_registration_binding"
				return code
			}
			raw, e := json.Marshal(machines.RebootRegistration{Registration: registration, Graph: result.graph})
			if e != nil || writeGraphArtifact(*registrationOutput, q.FleetProfile.Workspace, raw) != nil {
				r.Reason = "registration_export_refused"
				return code
			}
			hash := sha256.Sum256(raw)
			r.RegistrationArtifactSHA256 = hex.EncodeToString(hash[:])
			r.RegistrationSHA256 = registration.SHA256()
		} else if *currentFile != "" || *currentPin != "" || *registrationID != "" {
			r.Reason = "invalid_registration_arguments"
			return code
		}
		if *graphOutput != "" {
			raw, e := json.Marshal(result.graph)
			if e != nil || writeGraphArtifact(*graphOutput, q.FleetProfile.Workspace, raw) != nil {
				r.Reason = "graph_export_refused"
				return code
			}
			hash := sha256.Sum256(raw)
			r.GraphArtifactSHA256 = hex.EncodeToString(hash[:])
		}
		r.Status = "observed"
		r.GraphSHA256 = result.graph.SHA256()
		r.Nodes = len(result.graph.Nodes)
		r.Owners = len(result.graph.Owners)
		return 0
	}
}

// Every path component is opened without following links. Ancestors are protected
// root-owned directories; only the final request must have exact mode0600/nlink1.
func readRequest(name string) ([]byte, error) {
	if !filepath.IsAbs(name) || filepath.Clean(name) != name {
		return nil, fmt.Errorf("path")
	}
	fd, e := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	parts := strings.Split(strings.TrimPrefix(name, "/"), "/")
	for i, p := range parts {
		flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
		if i < len(parts)-1 {
			flags |= unix.O_DIRECTORY
		}
		next, err := unix.Openat(fd, p, flags, 0)
		unix.Close(fd)
		if err != nil {
			return nil, err
		}
		fd = next
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Mode&0022 != 0 {
			unix.Close(fd)
			return nil, fmt.Errorf("owner")
		}
		if i == len(parts)-1 {
			if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Nlink != 1 || st.Size < 1 || st.Size > hostruntime.MaxRebootContractBytes {
				unix.Close(fd)
				return nil, fmt.Errorf("file")
			}
		}
	}
	f := os.NewFile(uintptr(fd), "request")
	defer f.Close()
	var before, after unix.Stat_t
	if unix.Fstat(fd, &before) != nil {
		return nil, fmt.Errorf("stat")
	}
	raw, e := io.ReadAll(io.LimitReader(f, hostruntime.MaxRebootContractBytes+1))
	if e != nil || unix.Fstat(fd, &after) != nil || before.Dev != after.Dev || before.Ino != after.Ino || before.Mode != after.Mode || before.Uid != after.Uid || before.Gid != after.Gid || before.Nlink != after.Nlink || before.Size != after.Size || before.Mtim != after.Mtim || before.Ctim != after.Ctim || len(raw) > hostruntime.MaxRebootContractBytes {
		return nil, fmt.Errorf("changed")
	}
	return raw, nil
}
func strictJSON(raw []byte, out any) error {
	if !utf8.Valid(raw) {
		return fmt.Errorf("utf8")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if e := uniqueValue(d); e != nil {
		return e
	}
	if _, e := d.Token(); e != io.EOF {
		return fmt.Errorf("trailing")
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(out)
}
func uniqueValue(d *json.Decoder) error { return uniqueDepth(d, 0) }
func uniqueDepth(d *json.Decoder, depth int) error {
	if depth > 64 {
		return fmt.Errorf("depth")
	}
	t, e := d.Token()
	if e != nil {
		return e
	}
	delim, ok := t.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for d.More() {
			key, e := d.Token()
			if e != nil {
				return e
			}
			s, ok := key.(string)
			s = strings.ToLower(s)
			if !ok || seen[s] {
				return fmt.Errorf("duplicate")
			}
			seen[s] = true
			if e = uniqueDepth(d, depth+1); e != nil {
				return e
			}
		}
	case '[':
		for d.More() {
			if e = uniqueDepth(d, depth+1); e != nil {
				return e
			}
		}
	default:
		return fmt.Errorf("delimiter")
	}
	_, e = d.Token()
	return e
}
