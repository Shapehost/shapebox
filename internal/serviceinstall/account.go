package serviceinstall

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"time"
)

type Account struct {
	Name  string `json:"name"`
	UID   uint32 `json:"uid"`
	GID   uint32 `json:"gid"`
	Home  string `json:"home"`
	Shell string `json:"shell"`
}

// accountName is the pre-provisioned runtime account of the node service and
// the helper sockets (UID and GID 61002).
const accountName = "shapebox"

var requiredAccount = Account{accountName, UID, GID, "/nonexistent", "/usr/sbin/nologin"}

func parseAccount(passwd, group, groups string) (Account, error) {
	p := strings.Split(strings.TrimSpace(passwd), ":")
	g := strings.Split(strings.TrimSpace(group), ":")
	ids := strings.Fields(groups)
	if len(p) != 7 || p[0] != accountName || p[2] != "61002" || p[3] != "61002" || p[5] != "/nonexistent" || p[6] != "/usr/sbin/nologin" || len(g) != 4 || g[0] != accountName || g[2] != "61002" || len(ids) < 1 || ids[0] != accountName {
		return Account{}, errors.New("pre-provisioned shapebox UID/GID61002 nologin account required")
	}
	for _, id := range ids[1:] {
		if id != "61002" {
			return Account{}, errors.New("service account has supplemental privileges")
		}
	}
	return requiredAccount, nil
}

// Keep the buffer private so io.Copy cannot bypass Write via ReadFrom.
type boundedOutput struct{ buf bytes.Buffer }

func (b *boundedOutput) Write(p []byte) (int, error) {
	if len(p) > 16384-b.buf.Len() {
		return 0, errors.New("command output limit")
	}
	return b.buf.Write(p)
}

func commandContext(ctx context.Context, binary string, args ...string) (context.Context, context.CancelFunc) {
	timeout := 20 * time.Second
	if binary == "/usr/bin/systemctl" && len(args) == 2 && args[0] == "start" && args[1] == helperUnitName {
		// Type=notify makes systemctl wait for helper readiness. Allow the
		// optional forwarding unit (30s), systemd's usual start timeout
		// (90s) and a small margin, still inside Apply's overall deadline.
		timeout = 125 * time.Second
	}
	return context.WithTimeout(ctx, timeout)
}

func command(ctx context.Context, binary string, args ...string) ([]byte, error) {
	ctx, cancel := commandContext(ctx, binary, args...)
	defer cancel()
	return runBoundedServiceCommand(ctx, binary, args...)
}

// Callers must supply the deadline for their particular service operation.
func runBoundedServiceCommand(ctx context.Context, binary string, args ...string) ([]byte, error) {
	if _, ok := ctx.Deadline(); !ok {
		return nil, errors.New("service command requires a deadline")
	}
	c := exec.CommandContext(ctx, binary, args...)
	c.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C", "SYSTEMD_PAGER=cat"}
	c.WaitDelay = time.Second
	var b boundedOutput
	c.Stdout = &b
	c.Stderr = &b
	if e := c.Run(); e != nil {
		return nil, errors.New("bounded service prerequisite command failed")
	}
	return b.buf.Bytes(), nil
}
func verifyAccount(ctx context.Context) (Account, error) {
	if _, e := os.Lstat("/nonexistent"); !os.IsNotExist(e) {
		return Account{}, errors.New("service account must not have an existing home directory")
	}
	passwd, e := command(ctx, "/usr/bin/getent", "passwd", accountName)
	if e != nil {
		return Account{}, e
	}
	group, e := command(ctx, "/usr/bin/getent", "group", accountName)
	if e != nil {
		return Account{}, e
	}
	groups, e := command(ctx, "/usr/bin/getent", "initgroups", accountName)
	if e != nil {
		return Account{}, e
	}
	numericUser, e := command(ctx, "/usr/bin/getent", "passwd", "61002")
	if e != nil || !bytes.Equal(bytes.TrimSpace(numericUser), bytes.TrimSpace(passwd)) {
		return Account{}, errors.New("numeric service UID mapping conflicts")
	}
	numericGroup, e := command(ctx, "/usr/bin/getent", "group", "61002")
	if e != nil || !bytes.Equal(bytes.TrimSpace(numericGroup), bytes.TrimSpace(group)) {
		return Account{}, errors.New("numeric service GID mapping conflicts")
	}
	return parseAccount(string(passwd), string(group), string(groups))
}
