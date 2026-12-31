package androidruntime

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

//go:embed testdata/captured-hostconfig.json
var capturedHostConfig []byte

type fakeRunner struct {
	c                      container
	exists, image          bool
	archiveErr, storageErr bool
	fail                   string
	calls                  []string
	inspectReply           []byte
}

func fixedContainer() container {
	var c container
	c.ID = strings.Repeat("a", 64)
	c.NetworkSettings.Networks = map[string]json.RawMessage{"bridge": json.RawMessage(`{}`)}
	c.Image = ImageID
	c.Config.Image = ImageID
	c.Config.Cmd = append([]string(nil), bootArgs...)
	c.HostConfig.Privileged = true
	c.HostConfig.NetworkMode = "bridge"
	c.HostConfig.RestartPolicy.Name = "no"
	c.HostConfig.LogConfig.Type = "local"
	c.HostConfig.LogConfig.Config = map[string]string{"max-size": "8m", "max-file": "2"}
	json.Unmarshal([]byte(`{"5555/tcp":[{"HostIp":"127.0.0.1","HostPort":"5555"}]}`), &c.HostConfig.PortBindings)
	json.Unmarshal([]byte(`{"5555/tcp":[{"HostIp":"127.0.0.1","HostPort":"5555"}]}`), &c.NetworkSettings.Ports)
	json.Unmarshal([]byte(`[{"Type":"bind","Source":"/data/android","Destination":"/data","Propagation":"rprivate","RW":true}]`), &c.Mounts)
	return c
}
func (f *fakeRunner) VerifyStorage() error {
	if f.storageErr {
		return errors.New("storage")
	}
	return nil
}
func (f *fakeRunner) VerifyArchive() error {
	if f.archiveErr {
		return errors.New("archive")
	}
	return nil
}
func (f *fakeRunner) Run(_ context.Context, bin string, args ...string) ([]byte, error) {
	cmd := strings.Join(args, " ")
	f.calls = append(f.calls, bin+" "+cmd)
	if bin != "/usr/bin/docker" {
		return nil, nil
	}
	switch args[0] {
	case "image":
		if args[1] == "ls" {
			if f.image {
				return []byte(ImageID), nil
			}
			return nil, nil
		}
		return json.Marshal([]map[string]any{{"Id": ImageID, "Config": map[string]any{}}})
	case "load":
		f.image = true
	case "ps":
		if f.exists {
			return []byte(f.c.ID), nil
		}
	case "create":
		f.exists = true
		f.c = fixedContainer()
		if f.fail == "create" {
			return nil, errors.New("lost reply")
		}
	case "inspect":
		if f.inspectReply != nil {
			return f.inspectReply, nil
		}
		return json.Marshal([]container{f.c})
	case "start":
		f.c.State.Running = true
		f.c.State.Pid = 42
		f.c.State.StartedAt = "2026-11-16T01:00:00.123456789Z"
		if f.fail == "start" {
			return nil, errors.New("lost reply")
		}
	default:
		return nil, errors.New("unexpected")
	}
	return nil, nil
}
func count(f *fakeRunner, word string) int {
	n := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, "/usr/bin/docker "+word+" ") {
			n++
		}
	}
	return n
}
func TestAndroidInspectRequiresExplicitPublicationPolicy(t *testing.T) {
	raw, err := json.Marshal([]container{fixedContainer()})
	if err != nil {
		t.Fatal(err)
	}
	// Mutate the wire reply before decoding. Marshaling a typed bool would
	// restore an omitted false and discard ambiguous keys.
	const policy = `"PublishAllPorts":false`
	const host = `"HostConfig":{`
	base := strings.Replace(string(raw), host, `"Other":{},"HostConfig":{"Other":{"PublishAllPorts":true},`, 1)
	if strings.Count(base, policy) != 1 || strings.Count(base, host) != 1 {
		t.Fatal("unexpected inspect fixture")
	}
	// Include trailing whitespace in the raw limit before JSON decoding.
	exact := base + strings.Repeat(" ", maxCommandOutput-len(base))
	for name, reply := range map[string]string{
		"explicit-false":   base,
		"exact-limit":      exact,
		"over-limit":       exact + " ",
		"missing":          strings.Replace(base, policy, `"Unused":false`, 1),
		"null":             strings.Replace(base, policy, `"PublishAllPorts":null`, 1),
		"string":           strings.Replace(base, policy, `"PublishAllPorts":"false"`, 1),
		"number":           strings.Replace(base, policy, `"PublishAllPorts":0`, 1),
		"true":             strings.Replace(base, policy, `"PublishAllPorts":true`, 1),
		"duplicate":        strings.Replace(base, policy, policy+","+policy, 1),
		"masked":           strings.Replace(base, policy, `"PublishAllPorts":true,`+policy, 1),
		"alias":            strings.Replace(base, policy, `"publishAllPorts":false`, 1),
		"extra-alias":      strings.Replace(base, policy, `"publishallports":true,`+policy, 1),
		"host-alias":       strings.Replace(base, host, `"hostConfig":{`, 1),
		"host-duplicate":   strings.Replace(base, host, `"HostConfig":{},`+host, 1),
		"host-extra-alias": strings.Replace(base, host, `"hostconfig":{},`+host, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if !json.Valid([]byte(reply)) {
				t.Fatal("malformed fixture")
			}
			_, err := inspect(t.Context(), &fakeRunner{inspectReply: []byte(reply)})
			if name == "explicit-false" || name == "exact-limit" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err != ErrUnconfirmed {
				t.Fatalf("expected refusal, got %v", err)
			}
		})
	}
}

func TestFreshStartupAndExactReuse(t *testing.T) {
	f := &fakeRunner{}
	if Start(context.Background(), f) != nil {
		t.Fatal("fresh")
	}
	if count(f, "load") != 1 || count(f, "create") != 1 || count(f, "start") != 1 {
		t.Fatal(f.calls)
	}
	f.calls = nil
	if Start(context.Background(), f) != nil || count(f, "load")+count(f, "create")+count(f, "start") != 0 {
		t.Fatal("reuse mutated", f.calls)
	}
}
func TestUncertainCreateAndStartReplayExactContainer(t *testing.T) {
	for _, phase := range []string{"create", "start"} {
		t.Run(phase, func(t *testing.T) {
			f := &fakeRunner{fail: phase}
			if Start(context.Background(), f) == nil {
				t.Fatal("lost response accepted")
			}
			id := f.c.ID
			f.fail = ""
			f.calls = nil
			if Start(context.Background(), f) != nil || f.c.ID != id || count(f, "create") != 0 || count(f, "load") != 0 {
				t.Fatal("recreated after uncertainty", f.calls)
			}
		})
	}
}
func TestForeignContainerNeverRepaired(t *testing.T) {
	for name, mutate := range map[string]func(*container){"device": func(c *container) { c.HostConfig.Devices = []json.RawMessage{json.RawMessage(`{}`)} }, "security": func(c *container) { c.HostConfig.SecurityOpt = []string{"unconfined"} }, "extra-network": func(c *container) { c.NetworkSettings.Networks["foreign"] = json.RawMessage(`{}`) }, "env": func(c *container) { c.Config.Env = []string{"FOREIGN=1"} }, "image": func(c *container) { c.Image = "foreign" }, "host-network": func(c *container) { c.HostConfig.NetworkMode = "host" }, "public-adb": func(c *container) {
		p := c.HostConfig.PortBindings["5555/tcp"]
		p[0].HostIP = "0.0.0.0"
		c.HostConfig.PortBindings["5555/tcp"] = p
	}, "extra-mount": func(c *container) { c.Mounts = append(c.Mounts, c.Mounts[0]) }, "command": func(c *container) { c.Config.Cmd = []string{"foreign"} }, "autostart": func(c *container) { c.HostConfig.RestartPolicy.Name = "always" }} {
		t.Run(name, func(t *testing.T) {
			f := &fakeRunner{exists: true, image: true, c: fixedContainer()}
			mutate(&f.c)
			if Start(context.Background(), f) == nil || count(f, "start")+count(f, "create")+count(f, "load") != 0 {
				t.Fatal("foreign profile changed", f.calls)
			}
		})
	}
}
func TestUntrustedInputsRefuseBeforeImport(t *testing.T) {
	f := &fakeRunner{storageErr: true}
	if Start(context.Background(), f) == nil || len(f.calls) != 0 {
		t.Fatal("storage bypass")
	}
	f = &fakeRunner{archiveErr: true}
	if Start(context.Background(), f) == nil || count(f, "load") != 0 || count(f, "create") != 0 {
		t.Fatal("archive bypass")
	}
}

func TestCapturedPrivilegedDockerDefault(t *testing.T) {
	f := &fakeRunner{exists: true, image: true, c: fixedContainer()}
	if e := json.Unmarshal(capturedHostConfig, &f.c.HostConfig); e != nil {
		t.Fatal(e)
	}
	if len(f.c.HostConfig.SecurityOpt) != 1 || f.c.HostConfig.SecurityOpt[0] != "label=disable" {
		t.Fatal("captured profile changed")
	}
	if !validContainer(f.c) {
		t.Fatal("captured fixed privileged host profile refused")
	}
	if e := Start(context.Background(), f); e != nil {
		t.Fatal(e)
	}
	if count(f, "create") != 0 || count(f, "load") != 0 || count(f, "start") != 1 {
		t.Fatal("existing captured container was replaced")
	}
	for _, options := range [][]string{{"label=disable", "label=disable"}, {"label=disable", "seccomp=unconfined"}, {"apparmor=unconfined"}, {"label=type:foreign"}, {"label=disable "}, {"unconfined"}} {
		c := fixedContainer()
		c.HostConfig.SecurityOpt = options
		if validContainer(c) {
			t.Fatal("foreign security override accepted", options)
		}
	}
	if ValidSecurityOptions(false, []string{"label=disable"}) || ValidSecurityOptions(false, nil) {
		t.Fatal("unprivileged profile accepted")
	}
}

type failingStageRunner struct {
	*fakeRunner
	command string
}

func (r failingStageRunner) Run(ctx context.Context, bin string, args ...string) ([]byte, error) {
	if strings.Join(args, " ") == r.command {
		return []byte("private command output"), errors.New("postgres://secret user payload")
	}
	return r.fakeRunner.Run(ctx, bin, args...)
}
func TestStartupStagesDoNotLeakCommandFailures(t *testing.T) {
	for _, tc := range []struct{ command, stage string }{
		{"image ls --no-trunc --format {{.ID}}", "image_list"},
		{"load --input /data/import/redroid.tar", "image_load"},
		{"image inspect " + ImageID, "image_inspect"},
		{"ps --all --no-trunc --filter name=^/agents-cloud-android$ --format {{.ID}}", "container_list"},
		{"inspect --type container agents-cloud-android", "container_inspect_before"},
		{"start " + strings.Repeat("a", 64), "container_start"},
	} {
		t.Run(tc.stage, func(t *testing.T) {
			r := failingStageRunner{fakeRunner: &fakeRunner{}, command: tc.command}
			err := Start(context.Background(), r)
			if !errors.Is(err, ErrUnconfirmed) || err.Error() != "Android startup unconfirmed (stage="+tc.stage+")" {
				t.Fatal("unexpected sanitized failure", err)
			}
		})
	}
	for _, tc := range []struct {
		runner *fakeRunner
		stage  string
	}{
		{&fakeRunner{storageErr: true}, "storage"}, {&fakeRunner{archiveErr: true}, "image_archive"}, {&fakeRunner{fail: "create"}, "container_create"},
	} {
		err := Start(context.Background(), tc.runner)
		if !errors.Is(err, ErrUnconfirmed) || err.Error() != "Android startup unconfirmed (stage="+tc.stage+")" {
			t.Fatal("failure stage lost", err)
		}
	}
}

// A caller-controlled wrapper must not be able to supply a trusted label.
type untrustedStartupWrapper struct{ cause error }

func (w untrustedStartupWrapper) Error() string { panic("must not format foreign errors") }
func (w untrustedStartupWrapper) Unwrap() error { return w.cause }

func TestStartupFailureMessage(t *testing.T) {
	for _, stage := range []startupStage{
		"startup_identity", "startup_lock", "storage", "docker_info",
		"firewall_input", "firewall_forward",
		"image_list", "image_archive", "image_load", "image_inspect",
		"container_list", "container_create", "container_inspect_before",
		"container_image_profile", "container_start", "container_inspect_after",
		"adb_connect", "text_helper",
	} {
		err := startupStageError{stage}
		want := "Android startup unconfirmed (stage=" + string(stage) + ")"
		if StartupFailureMessage(err) != want || err.Error() != want || !errors.Is(err, ErrUnconfirmed) {
			t.Fatalf("unexpected startup diagnostic for %s", stage)
		}
	}

	known := startupStageError{"image_load"}
	for _, err := range []error{
		nil, ErrUnconfirmed, errors.New(known.Error()), untrustedStartupWrapper{known},
		errors.Join(known, errors.New("private output")), startupStageError{},
		startupStageError{"image_load\nprivate output"}, startupStageError{"future_stage"},
	} {
		if StartupFailureMessage(err) != "Android startup unconfirmed" {
			t.Fatal("unexpected diagnostic for untrusted error")
		}
	}
}

func TestTextSetupRunnerFencesCurrentIncarnation(t *testing.T) {
	for _, change := range []string{"pid", "start", "profile", "stopped"} {
		t.Run(change, func(t *testing.T) {
			f := &fakeRunner{c: fixedContainer(), exists: true, image: true}
			f.c.State.Running = true
			f.c.State.Pid = 100
			f.c.State.StartedAt = "2026-11-16T01:00:00Z"
			epoch, e := ContainerEpoch(f.c.ID, true, f.c.State.Pid, f.c.State.StartedAt)
			if e != nil {
				t.Fatal(e)
			}
			id, run, e := textStartupRunner(context.Background(), f, epoch)
			if e != nil || id != f.c.ID {
				t.Fatal(e)
			}
			switch change {
			case "pid":
				f.c.State.Pid++
			case "start":
				f.c.State.StartedAt = "2026-11-16T02:00:00Z"
			case "profile":
				f.c.Config.User = "other"
			case "stopped":
				f.c.State.Running = false
			}
			before := len(f.calls)
			if _, e = run(context.Background(), "/usr/bin/docker", "exec", "--user", "0", id, "/system/bin/pm", "install"); e == nil {
				t.Fatal("drift accepted")
			}
			for _, call := range f.calls[before:] {
				if strings.Contains(call, " exec ") {
					t.Fatal("mutation after drift")
				}
			}
		})
	}
}
