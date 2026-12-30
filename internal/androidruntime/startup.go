// Package androidruntime owns the fixed Android guest startup profile. It never
// pulls images or repairs/replaces foreign containers.
package androidruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"time"
)

const ImageID = "sha256:639792975c26fa2920562c5b8dfbb808405f4a6ecce8fb65005e07b484d4d392"
const ArchiveSHA256 = "caf4bce414d1cc0f9228a4fbfc29c0ddef6df483d5a2d5d0909b01d1cc1f78c8"
const Container = "agents-cloud-android"

var bootArgs = []string{"androidboot.use_memfd=true", "androidboot.redroid_gpu_mode=guest", "androidboot.redroid_width=720", "androidboot.redroid_height=1280"}
var ErrUnconfirmed = errors.New("Android startup unconfirmed")

type Runner interface {
	Run(context.Context, string, ...string) ([]byte, error)
	VerifyStorage() error
	VerifyArchive() error
}
type container struct {
	ID     string `json:"Id"`
	Image  string
	Config struct {
		Image            string
		Cmd              []string
		Env              []string
		Entrypoint       []string
		User, WorkingDir string
	}
	State struct {
		Running   bool
		Pid       int
		StartedAt string
	}
	HostConfig struct {
		Binds, CapAdd, CapDrop, SecurityOpt, ExtraHosts, Dns, DnsSearch, GroupAdd []string
		Devices                                                                   []json.RawMessage
		DeviceRequests                                                            []json.RawMessage
		Tmpfs                                                                     map[string]string
		Sysctls                                                                   map[string]string
		PidMode, IpcMode, UTSMode                                                 string
		PublishAllPorts                                                           bool
		Privileged                                                                bool
		NetworkMode                                                               string
		ReadonlyRootfs                                                            bool
		RestartPolicy                                                             struct{ Name string }
		PortBindings                                                              map[string][]PortBinding
		LogConfig                                                                 struct {
			Type   string
			Config map[string]string
		}
	}
	NetworkSettings struct {
		Networks map[string]json.RawMessage
		Ports    map[string][]PortBinding
	}
	Mounts []struct {
		Type, Source, Destination, Propagation string
		RW                                     bool
	}

	// Only inspect sets these local values. Docker JSON cannot supply them.
	inspectBytes int
	epoch        string
}

func lowerHex(value string, length int) bool {
	if len(value) != length || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

// ContainerEpoch identifies the same running incarnation for startup and
// typed Android actions. Preserve the exact timestamp bytes in the digest.
func ContainerEpoch(id string, running bool, pid int, startedAt string) (string, error) {
	started, e := time.Parse(time.RFC3339Nano, startedAt)
	if e != nil || started.IsZero() || !running || pid <= 1 || !lowerHex(id, 64) {
		return "", ErrUnconfirmed
	}
	raw := id + "\n" + strconv.Itoa(pid) + "\n" + startedAt
	h := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(h[:]), nil
}

func validContainer(c container) bool {
	h := c.HostConfig
	if len(h.Binds)+len(h.CapAdd)+len(h.CapDrop)+len(h.ExtraHosts)+len(h.Dns)+len(h.DnsSearch)+len(h.GroupAdd)+len(h.Devices)+len(h.DeviceRequests)+len(h.Tmpfs)+len(h.Sysctls) > 0 || !ValidSecurityOptions(h.Privileged, h.SecurityOpt) || h.PublishAllPorts || h.PidMode != "" || h.UTSMode != "" || (h.IpcMode != "" && h.IpcMode != "private") {
		return false
	}
	if len(c.NetworkSettings.Networks) != 1 {
		return false
	}
	if _, ok := c.NetworkSettings.Networks["bridge"]; !ok {
		return false
	}
	if !lowerHex(c.ID, 64) || c.Image != ImageID || c.Config.Image != ImageID || !reflect.DeepEqual(c.Config.Cmd, bootArgs) || !c.HostConfig.Privileged || c.HostConfig.NetworkMode != "bridge" || c.HostConfig.ReadonlyRootfs || c.HostConfig.RestartPolicy.Name != "no" || len(c.Mounts) != 1 {
		return false
	}
	// Configured and live publication must both be the single loopback ADB port.
	if !ValidPortBindings(c.HostConfig.PortBindings) || !ValidRuntimePorts(c.NetworkSettings.Ports, c.State.Running) {
		return false
	}
	m := c.Mounts[0]
	if m.Type != "bind" || m.Source != ContainerBind.Path || m.Destination != ContainerBind.ContainerPath || m.Propagation != "rprivate" || !m.RW {
		return false
	}
	return c.HostConfig.LogConfig.Type == "local" && reflect.DeepEqual(c.HostConfig.LogConfig.Config, map[string]string{"max-size": "8m", "max-file": "2"})
}
func inspect(ctx context.Context, r Runner) (container, error) {
	var list []container
	b, e := r.Run(ctx, "/usr/bin/docker", "inspect", "--type", "container", Container)
	if e != nil || !InspectPublicationDisabled(b) || json.Unmarshal(b, &list) != nil || len(list) != 1 || !validContainer(list[0]) {
		return container{}, ErrUnconfirmed
	}
	c := list[0]
	// Never infer a stopped container from an omitted or ambiguous flag.
	// Typed decoding alone also merges duplicate or case-variant identities.
	var objects []json.RawMessage
	if json.Unmarshal(b, &objects) != nil || len(objects) != 1 || inspectField(objects[0], "Id") == nil {
		return container{}, ErrUnconfirmed
	}
	state := inspectField(objects[0], "State")
	if string(inspectField(state, "Running")) != strconv.FormatBool(c.State.Running) {
		return container{}, ErrUnconfirmed
	}
	if c.State.Running {
		if inspectField(state, "Pid") == nil || inspectField(state, "StartedAt") == nil {
			return container{}, ErrUnconfirmed
		}
		c.epoch, e = ContainerEpoch(c.ID, true, c.State.Pid, c.State.StartedAt)
		if e != nil {
			return container{}, ErrUnconfirmed
		}
	}
	c.inspectBytes = len(b)
	return c, nil
}

type startupInspection struct {
	epoch         string
	before, after int
}

// Start is restart-safe only for the exact fixed profile. Failed or ambiguous
// commands leave their effects for exact inspection on the next service start.
func Start(ctx context.Context, r Runner) error {
	return startWithInspection(ctx, r, &startupInspection{})
}

func startWithInspection(ctx context.Context, r Runner, sample *startupInspection) (err error) {
	*sample = startupInspection{}
	stage := startupStage("storage")
	defer func() {
		if err != nil {
			err = startupStageError{stage}
		}
	}()

	if r.VerifyStorage() != nil {
		return ErrUnconfirmed
	}
	stage = "firewall_input"
	// Defense in depth for both proxy listeners and Docker's forwarded DNAT path.
	for _, binary := range []string{"/usr/sbin/iptables", "/usr/sbin/ip6tables"} {
		for _, port := range []string{"5037", "5555"} {
			args := []string{"INPUT", "!", "-i", "lo", "-p", "tcp", "--dport", port, "-j", "DROP"}
			if _, e := r.Run(ctx, binary, append([]string{"-w", "5", "-C"}, args...)...); e != nil {
				if _, e = r.Run(ctx, binary, append([]string{"-w", "5", "-I"}, args...)...); e != nil {
					return ErrUnconfirmed
				}
			}
		}
	}
	// Default bridge has no IPv6 publication; IPv4 Docker forwarding must still
	// reject non-loopback ingress even where local publication uses DNAT.
	stage = "firewall_forward"
	args := []string{"DOCKER-USER", "!", "-i", "lo", "-p", "tcp", "--dport", "5555", "-j", "DROP"}
	if _, e := r.Run(ctx, "/usr/sbin/iptables", append([]string{"-w", "5", "-C"}, args...)...); e != nil {
		if _, e = r.Run(ctx, "/usr/sbin/iptables", append([]string{"-w", "5", "-I"}, args...)...); e != nil {
			return ErrUnconfirmed
		}
	}
	stage = "image_list"
	images, e := r.Run(ctx, "/usr/bin/docker", "image", "ls", "--no-trunc", "--format", "{{.ID}}")
	if e != nil {
		return ErrUnconfirmed
	}
	found := false
	for _, id := range strings.Fields(string(images)) {
		if id == ImageID {
			found = true
		}
	}
	if !found {
		stage = "image_archive"
		if r.VerifyArchive() != nil {
			return ErrUnconfirmed
		}
		stage = "image_load"
		if _, e = r.Run(ctx, "/usr/bin/docker", "load", "--input", "/data/import/redroid.tar"); e != nil {
			return ErrUnconfirmed
		}
	}
	stage = "image_inspect"
	image, e := r.Run(ctx, "/usr/bin/docker", "image", "inspect", ImageID)
	var imagesConfig []struct {
		ID     string `json:"Id"`
		Config struct {
			Env, Entrypoint  []string
			User, WorkingDir string
		}
	}
	if e != nil || json.Unmarshal(image, &imagesConfig) != nil || len(imagesConfig) != 1 || imagesConfig[0].ID != ImageID {
		return ErrUnconfirmed
	}
	stage = "container_list"
	ids, e := r.Run(ctx, "/usr/bin/docker", "ps", "--all", "--no-trunc", "--filter", "name=^/"+Container+"$", "--format", "{{.ID}}")
	if e != nil || len(strings.Fields(string(ids))) > 1 {
		return ErrUnconfirmed
	}
	if strings.TrimSpace(string(ids)) == "" {
		stage = "container_create"
		argv := []string{"create", "--name", Container, "--pull", "never", "--privileged", "--network", "bridge", "--publish", ADBHostIP + ":" + ADBHostPort + ":" + ADBContainerPort, "--restart", "no", "--log-driver", "local", "--log-opt", "max-size=8m", "--log-opt", "max-file=2", "--mount", "type=bind,src=" + ContainerBind.Path + ",dst=" + ContainerBind.ContainerPath, ImageID}
		argv = append(argv, bootArgs...)
		if _, e = r.Run(ctx, "/usr/bin/docker", argv...); e != nil {
			return ErrUnconfirmed
		}
	}
	stage = "container_inspect_before"
	c, e := inspect(ctx, r)
	if e != nil {
		return e
	}
	imageConfig := imagesConfig[0].Config
	matchesImage := func(c container) bool {
		return reflect.DeepEqual(c.Config.Env, imageConfig.Env) && reflect.DeepEqual(c.Config.Entrypoint, imageConfig.Entrypoint) && c.Config.User == imageConfig.User && c.Config.WorkingDir == imageConfig.WorkingDir
	}
	stage = "container_image_profile"
	if !matchesImage(c) {
		return ErrUnconfirmed
	}
	if !c.State.Running {
		stage = "container_start"
		if _, e = r.Run(ctx, "/usr/bin/docker", "start", c.ID); e != nil {
			return ErrUnconfirmed
		}
	}
	stage = "container_inspect_after"
	after, e := inspect(ctx, r)
	if e != nil || after.ID != c.ID || !matchesImage(after) || after.epoch == "" || (c.State.Running && after.epoch != c.epoch) {
		return ErrUnconfirmed
	}
	sample.epoch = after.epoch
	if !c.State.Running {
		sample.before, sample.after = c.inspectBytes, after.inspectBytes
	}
	return nil
}

// Fence helper setup commands to one running container incarnation/profile.
func textStartupRunner(ctx context.Context, r Runner, expectedEpoch string) (string, func(context.Context, string, ...string) ([]byte, error), error) {
	before, err := inspect(ctx, r)
	if err != nil || expectedEpoch == "" || before.epoch != expectedEpoch {
		return "", nil, ErrUnconfirmed
	}
	check := func() error {
		after, e := inspect(ctx, r)
		if e != nil || after.ID != before.ID || after.State != before.State || !reflect.DeepEqual(after.Config, before.Config) {
			return ErrUnconfirmed
		}
		return nil
	}
	run := func(c context.Context, bin string, args ...string) ([]byte, error) {
		if check() != nil {
			return nil, ErrUnconfirmed
		}
		raw, e := r.Run(c, bin, args...)
		if e != nil || check() != nil {
			return nil, ErrUnconfirmed
		}
		return raw, nil
	}
	return before.ID, run, nil
}
