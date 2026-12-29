//go:build linux

package androidruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStartupObservationChildEnvironment(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", "/run/unused-test-socket")
	t.Setenv("INVOCATION_ID", strings.Repeat("a", 32))
	t.Setenv("DOCKER_HOST", "unix:///run/unused-test-daemon")
	got, err := startupOutput(t.Context(), "/usr/bin/env")
	if err != nil || string(got) != "PATH=/usr/sbin:/usr/bin:/sbin:/bin\nLC_ALL=C\nHOME=/root\n" {
		t.Fatal("startup observation must use only its fixed child environment")
	}
}

const observedBoot = "6018b34e-42af-4217-85b3-b939cb71d212"
const observedUnit = `Id=agents-cloud-android.service
Type=oneshot
LoadState=loaded
ActiveState=active
SubState=exited
Result=success
RemainAfterExit=yes
InvocationID=cccccccccccccccccccccccccccccccc
ExecMainCode=1
ExecMainStatus=0
ExecMainPID=712
FragmentPath=/etc/systemd/system/agents-cloud-android.service
NeedDaemonReload=no
DropInPaths=
`

func TestStartupObservationRequiresSuccessfulInvocation(t *testing.T) {
	got, err := parseStartupUnit(observedBoot, observedUnit)
	if err != nil || got != (startupUnit{observedBoot, strings.Repeat("c", 32), 712}) {
		t.Fatal("valid oneshot refused")
	}
	for from, to := range map[string]string{
		"Id=agents-cloud-android.service": "Id=other.service", "Result=success": "Result=failed",
		"ExecMainPID=712": "MainPID=712", "ExecMainCode=1": "ExecMainCode=2", "ExecMainStatus=0": "ExecMainStatus=1",
		"SubState=exited": "SubState=running", "ActiveState=active": "ActiveState=activating",
		"NeedDaemonReload=no": "NeedDaemonReload=yes", "DropInPaths=": "DropInPaths=/other",
		"Type=oneshot": "Type=simple", "InvocationID=": "InvocationID=../",
		"RemainAfterExit=yes": "RemainAfterExit=no", "LoadState=loaded": "LoadState=error",
		"FragmentPath=/etc": "FragmentPath=/run",
	} {
		if _, err := parseStartupUnit(observedBoot, strings.Replace(observedUnit, from, to, 1)); !errors.Is(err, ErrUnconfirmed) {
			t.Fatal("ambiguous service status accepted", from)
		}
	}
	for _, extra := range []string{"ExecMainPID=712\n", "Result=success\n", "Extra=private\n", "\n"} {
		if _, err := parseStartupUnit(observedBoot, observedUnit+extra); err == nil {
			t.Fatal("extra service field accepted")
		}
	}
}

func TestStartupObservationBindsBothSnapshots(t *testing.T) {
	row := strings.Repeat("a", 64) + "\t" + ImageID + "\ttrue\t42\t2026-11-16T01:00:00.123456789Z\ttrue\n"
	for _, bad := range []string{row + row, strings.Replace(row, ImageID, "other", 1), strings.TrimSpace(row),
		strings.Replace(row, "\t42\t", "\t1\t", 1), strings.Replace(row, "true", "false", 1), strings.TrimSuffix(row, "true\n") + "\"true\"\n"} {
		if _, err := parseStartupContainer(bad); err == nil {
			t.Fatal("invalid container projection accepted")
		}
	}
	for _, fault := range []string{"", "boot", "invocation", "pid", "restart", "replaced", "second_unit", "service_error", "missing", "stale", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			r, run, _ := receiptFixture(t)
			if err := r.publishAt(t.Context(), run, uint32(os.Geteuid())); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var order string
			s := startupSource{
				unit: func(context.Context) (startupUnit, error) {
					order += "u"
					u, err := parseStartupUnit(observedBoot, observedUnit)
					switch fault {
					case "boot":
						u.boot = "7018b34e-42af-4217-85b3-b939cb71d212"
					case "invocation":
						u.invocation = strings.Repeat("d", 32)
					case "pid":
						u.pid++
					case "second_unit":
						if len(order) > 1 {
							u.invocation = strings.Repeat("e", 32)
						}
					case "service_error":
						return startupUnit{}, errors.New("private output")
					}
					return u, err
				},
				container: func(context.Context) (startupContainer, error) {
					order += "c"
					data := row
					if len(order) > 2 {
						if fault == "restart" {
							data = strings.Replace(row, ".123456789", ".123456790", 1)
						}
						if fault == "replaced" {
							data = strings.Replace(row, strings.Repeat("a", 64), strings.Repeat("d", 64), 1)
						}
					}
					return parseStartupContainer(data)
				},
				read: func(id string) (startupReceipt, error) {
					order += "r"
					if fault == "missing" {
						return startupReceipt{}, errors.New("private path")
					}
					if fault == "cancel" {
						cancel()
					}
					value, err := readStartupAt(run, uint32(os.Geteuid()), id)
					if fault == "stale" {
						value.ContainerEpoch = strings.Repeat("b", 64)
					}
					return value, err
				},
			}
			got, err := s.collect(ctx)
			if fault != "" {
				if err != ErrUnconfirmed || got != (startupObservation{}) {
					t.Fatal("unconfirmed observation returned data or diagnostic details")
				}
				return
			}
			raw, _ := json.Marshal(got)
			if err != nil || order != "ucrcu" || got.BeforeBytes != 65536 || got.AfterBytes != 8192 || !got.Privileged ||
				got.ContainerEpoch != r.ContainerEpoch || len(raw) >= 512 || bytes.Contains(raw, []byte("invocation")) ||
				bytes.Contains(raw, []byte("startup_pid")) || bytes.Contains(raw, []byte("StartedAt")) {
				t.Fatal("invalid or overbroad observation")
			}
		})
	}
}

func TestStartupObservationRejectsAmbiguousReceipt(t *testing.T) {
	for _, fault := range []string{"foreign", "directory", "mode", "link", "symlink", "duplicate", "unknown", "oversize", "trailing", "truncated"} {
		t.Run(fault, func(t *testing.T) {
			r, run, path := receiptFixture(t)
			uid := uint32(os.Geteuid())
			if err := r.publishAt(t.Context(), run, uid); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "foreign":
				uid++
			case "directory":
				err = os.Chmod(filepath.Dir(path), 0755)
			case "mode":
				err = os.Chmod(path, 0644)
			case "link":
				err = os.Link(path, path+".link")
			case "symlink":
				if err = os.Rename(path, path+".real"); err == nil {
					err = os.Symlink(path+".real", path)
				}
			default:
				switch fault {
				case "duplicate":
					raw = append([]byte(`{"version":1,`), raw[1:]...)
				case "unknown":
					raw = append([]byte(`{"extra":1,`), raw[1:]...)
				case "oversize":
					raw = bytes.Repeat([]byte("x"), 513)
				case "trailing":
					raw = append(raw, '\n')
				case "truncated":
					raw = raw[:len(raw)-1]
				}
				err = os.WriteFile(path, raw, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if value, err := readStartupAt(run, uid, r.InvocationID); err != ErrUnconfirmed || value != (startupReceipt{}) {
				t.Fatal("ambiguous receipt accepted")
			}
		})
	}
}
