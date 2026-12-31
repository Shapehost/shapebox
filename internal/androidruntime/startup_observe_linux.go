//go:build linux

package androidruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

type startupUnit struct {
	boot, invocation string
	pid              int
}

type startupContainer struct {
	id, epoch  string
	privileged bool
}

// The observer already has the guest boot and container ID. Neither service
// metadata nor a Docker reply is forwarded to the node.
type startupObservation struct {
	Version        int    `json:"version"`
	GuestBootID    string `json:"guest_boot_id"`
	ContainerID    string `json:"container_id"`
	ContainerEpoch string `json:"container_epoch"`
	Privileged     bool   `json:"privileged"`
	BeforeBytes    int    `json:"before_bytes"`
	AfterBytes     int    `json:"after_bytes"`
}

type startupSource struct {
	unit      func(context.Context) (startupUnit, error)
	container func(context.Context) (startupContainer, error)
	read      func(string) (startupReceipt, error)
}

func (s startupSource) collect(ctx context.Context) (startupObservation, error) {
	before, err := s.unit(ctx)
	if err != nil {
		return startupObservation{}, ErrUnconfirmed
	}
	c, err := s.container(ctx)
	if err != nil {
		return startupObservation{}, ErrUnconfirmed
	}
	r, err := s.read(before.invocation)
	if err != nil || !r.valid() || r.InvocationID != before.invocation || r.StartupPID != before.pid ||
		r.GuestBootID != before.boot || r.ContainerEpoch != c.epoch {
		return startupObservation{}, ErrUnconfirmed
	}
	if current, err := s.container(ctx); err != nil || current != c {
		return startupObservation{}, ErrUnconfirmed
	}
	if after, err := s.unit(ctx); err != nil || after != before || ctx.Err() != nil {
		return startupObservation{}, ErrUnconfirmed
	}
	return startupObservation{
		Version: 1, GuestBootID: before.boot, ContainerID: c.id, ContainerEpoch: c.epoch,
		Privileged: c.privileged, BeforeBytes: r.BeforeBytes, AfterBytes: r.AfterBytes,
	}, nil
}

// ObserveStartup runs only as guest root under the node's fixed, bounded
// observer invocation. There is no caller-selected path, unit or container.
func ObserveStartup(ctx context.Context) ([]byte, error) {
	if os.Geteuid() != 0 || ctx.Err() != nil {
		return nil, ErrUnconfirmed
	}
	run, err := openStartupRun()
	if err != nil {
		return nil, ErrUnconfirmed
	}
	defer unix.Close(run)
	source := startupSource{unit: currentStartupUnit, container: currentStartupContainer,
		read: func(id string) (startupReceipt, error) { return readStartupAt(run, 0, id) }}
	value, err := source.collect(ctx)
	if err != nil {
		return nil, ErrUnconfirmed
	}
	raw, err := json.Marshal(value)
	if err != nil || len(raw) >= 512 {
		return nil, ErrUnconfirmed
	}
	return append(raw, '\n'), nil
}

func startupOutput(ctx context.Context, path string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "HOME=/root"}
	cmd.WaitDelay = time.Second
	var stdout, stderr output
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if cmd.Run() != nil || stdout.overflow || stderr.overflow || stderr.buf.Len() != 0 || stdout.buf.Len() > 4096 {
		return nil, ErrUnconfirmed
	}
	return stdout.buf.Bytes(), nil
}

func currentStartupUnit(ctx context.Context) (startupUnit, error) {
	boot, err := currentStartupBoot()
	if err != nil {
		return startupUnit{}, ErrUnconfirmed
	}
	raw, err := startupOutput(ctx, "/usr/bin/systemctl", "show", "agents-cloud-android.service",
		"--all", "--no-pager", "--property=Id,LoadState,Type,RemainAfterExit,ActiveState,SubState,Result,ExecMainCode,ExecMainStatus,FragmentPath,DropInPaths,NeedDaemonReload,InvocationID,ExecMainPID")
	if err != nil {
		return startupUnit{}, ErrUnconfirmed
	}
	return parseStartupUnit(boot, string(raw))
}

func parseStartupUnit(boot, raw string) (startupUnit, error) {
	expected := map[string]string{
		"Id": "agents-cloud-android.service", "LoadState": "loaded", "Type": "oneshot",
		"RemainAfterExit": "yes", "ActiveState": "active", "SubState": "exited", "Result": "success",
		"ExecMainCode": "1", "ExecMainStatus": "0", "NeedDaemonReload": "no", "DropInPaths": "",
		"FragmentPath": "/etc/systemd/system/agents-cloud-android.service",
	}
	if !startupBootID.MatchString(boot) || !strings.HasSuffix(raw, "\n") {
		return startupUnit{}, ErrUnconfirmed
	}
	values := make(map[string]string)
	for line := range strings.SplitSeq(strings.TrimSuffix(raw, "\n"), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if _, seen := values[key]; !ok || seen {
			return startupUnit{}, ErrUnconfirmed
		}
		values[key] = value
	}
	for key, want := range expected {
		if got, ok := values[key]; !ok || got != want {
			return startupUnit{}, ErrUnconfirmed
		}
	}
	pid, err := strconv.Atoi(values["ExecMainPID"])
	if len(values) != len(expected)+2 || !validInvocation(values["InvocationID"]) ||
		err != nil || pid <= 1 || strconv.Itoa(pid) != values["ExecMainPID"] {
		return startupUnit{}, ErrUnconfirmed
	}
	return startupUnit{boot, values["InvocationID"], pid}, nil
}

func currentStartupContainer(ctx context.Context) (startupContainer, error) {
	// Replace the observer's two existing Docker projections. Both now
	// identify the same incarnation on either side of the private read.
	const fields = "{{.Id}}\t{{.Image}}\t{{.State.Running}}\t{{.State.Pid}}\t{{.State.StartedAt}}\t{{json .HostConfig.Privileged}}"
	raw, err := startupOutput(ctx, "/usr/bin/docker", "inspect", "--type", "container", "--format", fields, Container)
	if err != nil {
		return startupContainer{}, ErrUnconfirmed
	}
	return parseStartupContainer(string(raw))
}

func parseStartupContainer(raw string) (startupContainer, error) {
	fields := strings.Split(strings.TrimSuffix(raw, "\n"), "\t")
	if !strings.HasSuffix(raw, "\n") || len(fields) != 6 || fields[1] != ImageID || fields[2] != "true" ||
		(fields[5] != "true" && fields[5] != "false") {
		return startupContainer{}, ErrUnconfirmed
	}
	pid, err := strconv.Atoi(fields[3])
	if err != nil || strconv.Itoa(pid) != fields[3] {
		return startupContainer{}, ErrUnconfirmed
	}
	epoch, err := ContainerEpoch(fields[0], true, pid, fields[4])
	if err != nil {
		return startupContainer{}, ErrUnconfirmed
	}
	return startupContainer{fields[0], epoch, fields[5] == "true"}, nil
}

func readStartupAt(run int, uid uint32, invocation string) (startupReceipt, error) {
	var root, dir, file, after, named unix.Stat_t
	if !validInvocation(invocation) || unix.Fstat(run, &root) != nil ||
		root.Mode&unix.S_IFMT != unix.S_IFDIR || root.Uid != uid || root.Mode&0022 != 0 {
		return startupReceipt{}, ErrUnconfirmed
	}
	const flags = unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK | unix.O_NOFOLLOW
	d, err := unix.Openat2(run, receiptDirectory, &unix.OpenHow{Flags: flags | unix.O_DIRECTORY, Resolve: receiptResolve})
	if err != nil {
		return startupReceipt{}, ErrUnconfirmed
	}
	defer unix.Close(d)
	if unix.Fstat(d, &dir) != nil || dir.Uid != uid || dir.Mode&07777 != 0700 {
		return startupReceipt{}, ErrUnconfirmed
	}
	name := invocation + ".json"
	fd, err := unix.Openat2(d, name, &unix.OpenHow{Flags: flags, Resolve: receiptResolve})
	if err != nil {
		return startupReceipt{}, ErrUnconfirmed
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	if unix.Fstat(fd, &file) != nil || file.Mode&unix.S_IFMT != unix.S_IFREG || file.Uid != uid ||
		file.Nlink != 1 || file.Mode&07777 != 0600 || file.Size < 1 || file.Size > 512 {
		return startupReceipt{}, ErrUnconfirmed
	}
	raw, err := io.ReadAll(io.LimitReader(f, 513))
	if err != nil || int64(len(raw)) != file.Size || unix.Fstat(fd, &after) != nil || file.Ctim != after.Ctim ||
		unix.Fstatat(d, name, &named, unix.AT_SYMLINK_NOFOLLOW) != nil || named.Dev != file.Dev || named.Ino != file.Ino || named.Ctim != file.Ctim ||
		unix.Fstatat(run, receiptDirectory, &named, unix.AT_SYMLINK_NOFOLLOW) != nil || named.Dev != dir.Dev || named.Ino != dir.Ino || named.Ctim != dir.Ctim {
		return startupReceipt{}, ErrUnconfirmed
	}
	var r startupReceipt
	if json.Unmarshal(raw, &r) != nil || !r.valid() || r.InvocationID != invocation {
		return startupReceipt{}, ErrUnconfirmed
	}
	encoded, err := json.Marshal(r)
	if err != nil || !bytes.Equal(raw, append(encoded, '\n')) {
		return startupReceipt{}, ErrUnconfirmed
	}
	return r, nil
}
