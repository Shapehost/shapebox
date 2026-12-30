//go:build linux

package androidtext

import (
	"bytes"
	"context"
	"io"
	"os/exec"
	"time"
)

// Send never puts text in argv, environment, stdout, stderr or diagnostic errors.
func Send(ctx context.Context, run Runner, container, operation, text string, check func() error) error {
	return send(ctx, run, runClient, container, operation, text, check)
}
func runClient(ctx context.Context, args []string, raw []byte) (string, error) {
	cmd := exec.CommandContext(ctx, "/usr/bin/docker", args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	cmd.Stdin = bytes.NewReader(raw)
	cmd.Stderr = io.Discard
	cmd.WaitDelay = time.Second
	out := &smallOutput{}
	cmd.Stdout = out
	err := cmd.Run()
	if out.overflow {
		return "", ErrUnconfirmed
	}
	return out.String(), err
}
func send(ctx context.Context, run Runner, client func(context.Context, []string, []byte) (string, error), container, operation, text string, check func() error) error {
	raw, err := Frame(operation, text)
	if err != nil {
		return err
	}
	if err = check(); err != nil || ctx.Err() != nil {
		return ErrUnconfirmed
	}
	uid, err := Verify(ctx, run, container)
	if err != nil {
		return err
	}
	if err = check(); err != nil || ctx.Err() != nil {
		return ErrUnconfirmed
	}
	// Bound the single app_process invocation separately. The checks
	// after a timely reply still share the original action deadline.
	clientCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	args := []string{"exec", "--user", "0", "-i", "-e", "CLASSPATH=" + ContainerAPK, container, "/system/bin/app_process", "/system/bin", "com.agentscloud.textime.Client", uid}
	out, err := client(clientCtx, args, raw)
	until, _ := clientCtx.Deadline()
	timely := clientCtx.Err() == nil && time.Now().Before(until)
	cancel()
	refused := out == "AC_TEXT_NO_EDITOR\n"
	if err != nil || !timely || (!refused && out != "AC_TEXT_COMMITTED\n") || ctx.Err() != nil {
		return ErrUnconfirmed
	}
	if err = check(); err != nil || ctx.Err() != nil {
		return ErrUnconfirmed
	}
	after, err := Verify(ctx, run, container)
	if err != nil || after != uid || ctx.Err() != nil {
		return ErrUnconfirmed
	}
	if refused {
		return ErrNoEditor
	}
	return nil
}

// Keep the buffer private so io.Copy cannot bypass Write via ReadFrom.
// Once the limit is exceeded, even a complete-looking prefix is unusable.
type smallOutput struct {
	buf      bytes.Buffer
	overflow bool
}

func (b *smallOutput) String() string {
	if b.overflow {
		return ""
	}
	return b.buf.String()
}

func (b *smallOutput) Write(p []byte) (int, error) {
	if b.overflow || len(p) > 64-b.buf.Len() {
		b.overflow = true
		return 0, ErrUnconfirmed
	}
	return b.buf.Write(p)
}
