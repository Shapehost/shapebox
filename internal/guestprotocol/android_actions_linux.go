//go:build linux

package guestprotocol

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"

	"github.com/ccycv/agents-cloud/internal/androidops"
	fs "github.com/ccycv/agents-cloud/internal/guestfilestream"
)

// Action exposes fixed Android operations. Tenant input never selects an
// executable, ADB endpoint, host path, shell script, or Android command option.
func (b *linuxAndroidBackend) Action(ctx context.Context, p AndroidProfile, q androidops.Request, binding androidops.Binding, operation string) (androidops.Result, error) {
	result := androidops.Result{Version: 1, OperationID: operation, DeviceID: q.DeviceID, Action: q.Action}
	raw, err := b.run(ctx, "/usr/bin/docker", "inspect", "--type", "container", p.Container)
	var containers []androidContainer
	if err != nil || json.Unmarshal(raw, &containers) != nil || len(containers) != 1 {
		return result, errAndroid
	}
	binding.ContainerID = containers[0].ID
	if !binding.Valid() || (q.Binding != nil && *q.Binding != binding) {
		return result, errAndroid
	}
	observation := AndroidObserveRequest(binding)
	ready, err := b.Observe(ctx, p, observation)
	if err != nil || ready.ValidateFor(observation, p) != nil || !ready.Ready {
		return result, errAndroid
	}
	result.Binding = binding
	android := func(args ...string) ([]byte, error) {
		if len(args) == 0 {
			return nil, errAndroid
		}
		args[0] = "/system/bin/" + args[0]
		return b.run(ctx, "/usr/bin/docker", append([]string{"exec", binding.ContainerID}, args...)...)
	}
	switch q.Action {
	case "describe":
	case "list":
		raw, err = android("pm", "list", "packages", "-3")
		if err != nil {
			return result, err
		}
		result.Packages, err = parseAndroidPackages(raw)
		if err != nil {
			return result, err
		}
	case "launch":
		raw, err = android("cmd", "package", "resolve-activity", "--brief", "--user", "0", "-a", "android.intent.action.MAIN", "-c", "android.intent.category.LAUNCHER", q.Package)
		component := strings.TrimSpace(string(raw))
		if err != nil || !androidops.ValidActivity(component, q.Package) {
			return result, errAndroid
		}
		raw, err = android("am", "start", "-W", "--user", "0", "-n", component)
		if err != nil || !strings.Contains(string(raw), "Status: ok\n") || !strings.Contains(string(raw), "Activity: "+component+"\n") {
			return result, errAndroid
		}
		result.Package = q.Package
		result.Activity = component
	case "install":
		engine, e := fs.NewEngine("/data", func(context.Context) (string, string, error) {
			raw, e := b.read("/proc/sys/kernel/random/boot_id")
			if e != nil {
				return "", "", e
			}
			return strings.TrimSpace(string(raw)), binding.AgentEpoch, nil
		})
		if e != nil {
			return result, e
		}
		defer engine.Close(context.Background())
		err = engine.ConsumeCommitted(ctx, q.Upload.Command, q.Upload.Descriptor, q.Upload.Receipt, func(apk *os.File) error {
			// Recheck the fixed container immediately before consuming the sealed file.
			if _, e := b.container(ctx, p, observation); e != nil {
				return e
			}
			cmd := exec.CommandContext(ctx, "/usr/bin/docker", "exec", "-i", binding.ContainerID, "/system/bin/cmd", "package", "install", "-S", strconv.FormatInt(q.Upload.Descriptor.Size, 10))
			cmd.Stdin = apk
			out := &androidActionOutput{}
			cmd.Stdout = out
			cmd.Stderr = out
			if e := cmd.Run(); e != nil {
				return e
			}
			if strings.TrimSpace(out.String()) != "Success" {
				return errAndroid
			}
			return nil
		})
		if err != nil {
			return result, err
		}
		result.InstalledSHA256 = q.Upload.Descriptor.ContentSHA256
	default:
		return result, errAndroid
	}
	if !result.ValidFor(q, operation) {
		return result, errAndroid
	}
	return result, nil
}
func parseAndroidPackages(raw []byte) ([]string, error) {
	if len(raw) > MaxOutput {
		return nil, errors.New("Android package list exceeds bound")
	}
	packages := []string{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line == "" {
			continue
		}
		p, ok := strings.CutPrefix(strings.TrimSuffix(line, "\r"), "package:")
		if !ok || !androidops.ValidPackage(p) || len(packages) >= androidops.MaxPackages {
			return nil, errAndroid
		}
		packages = append(packages, p)
	}
	sort.Strings(packages)
	for i := 1; i < len(packages); i++ {
		if packages[i-1] == packages[i] {
			return nil, errAndroid
		}
	}
	return packages, nil
}

type androidActionOutput struct{ bytes.Buffer }

func (o *androidActionOutput) Write(p []byte) (int, error) {
	if o.Len()+len(p) > MaxOutput {
		return 0, errAndroid
	}
	return o.Buffer.Write(p)
}
