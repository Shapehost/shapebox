package androidtext

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

type Runner func(context.Context, string, ...string) ([]byte, error)

func RootArgs(container string, args ...string) []string {
	return append([]string{"exec", "--user", "0", container}, args...)
}
func Verify(ctx context.Context, run Runner, container string) (string, error) {
	if !containerID.MatchString(container) {
		return "", ErrUnconfirmed
	}
	call := func(args ...string) ([]byte, error) {
		return run(ctx, "/usr/bin/docker", RootArgs(container, args...)...)
	}
	for _, entry := range []struct{ path, format, expected string }{{"/data/agents-cloud-managed", "%F:%u:%a", "directory:0:700"}, {ContainerAPK, "%F:%u:%h", "regular file:0:1"}} {
		raw, e := call("/system/bin/toybox", "stat", "-c", entry.format, entry.path)
		if e != nil || strings.TrimSpace(string(raw)) != entry.expected {
			return "", ErrUnconfirmed
		}
	}
	hash, err := call("/system/bin/toybox", "sha256sum", ContainerAPK)
	if err != nil || strings.TrimSpace(string(hash)) != APKHash+"  "+ContainerAPK {
		return "", ErrUnconfirmed
	}
	raw, err := call("/system/bin/pm", "path", "--user", "0", Package)
	path, ok := strings.CutPrefix(strings.TrimSpace(string(raw)), "package:")
	if !ok {
		return "", ErrUnconfirmed
	}
	pattern := regexp.MustCompile(`^/data/app/(?:~~[A-Za-z0-9_=-]+/)?com\.agentscloud\.textime-[A-Za-z0-9_=+-]+/base\.apk$`)
	if err != nil || !pattern.MatchString(path) {
		return "", ErrUnconfirmed
	}
	hash, err = call("/system/bin/toybox", "sha256sum", path)
	if err != nil || strings.TrimSpace(string(hash)) != APKHash+"  "+path {
		return "", ErrUnconfirmed
	}
	again, err := call("/system/bin/pm", "path", "--user", "0", Package)
	if err != nil || string(again) != string(raw) {
		return "", ErrUnconfirmed
	}
	uidRaw, err := call("/system/bin/pm", "list", "packages", "-U", "--user", "0", Package)
	match := regexp.MustCompile(`^package:com\.agentscloud\.textime uid:([1-9][0-9]{4,5})\s*$`).FindStringSubmatch(string(uidRaw))
	if err != nil || len(match) != 2 {
		return "", ErrUnconfirmed
	}
	uid, err := strconv.Atoi(match[1])
	if err != nil || uid < 10000 || uid > 199999 {
		return "", ErrUnconfirmed
	}
	ime, err := call("/system/bin/settings", "--user", "0", "get", "secure", "default_input_method")
	if err != nil || strings.TrimSpace(string(ime)) != Component {
		return "", ErrUnconfirmed
	}
	return fmt.Sprint(uid), nil
}
