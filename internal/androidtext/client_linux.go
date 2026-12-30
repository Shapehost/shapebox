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
	return out.String(), err
}
func send(ctx context.Context, run Runner, client func(context.Context, []string, []byte) (string, error), container, operation, text string, check func() error) error {
	raw, err := Frame(operation, text)
	if err != nil {
		return err
	}
	if err = check(); err != nil {
		return ErrUnconfirmed
	}
	uid, err := Verify(ctx, run, container)
	if err != nil {
		return err
	}
	if err = check(); err != nil {
		return ErrUnconfirmed
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	args := []string{"exec", "--user", "0", "-i", "-e", "CLASSPATH=" + ContainerAPK, container, "/system/bin/app_process", "/system/bin", "com.agentscloud.textime.Client", uid}
	out, err := client(ctx, args, raw)
	refused := out == "AC_TEXT_NO_EDITOR\n"
	if err != nil || (!refused && out != "AC_TEXT_COMMITTED\n") || ctx.Err() != nil {
		return ErrUnconfirmed
	}
	if err = check(); err != nil {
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

type smallOutput struct{ bytes.Buffer }

func (b *smallOutput) Write(p []byte) (int, error) {
	if b.Len()+len(p) > 64 {
		return 0, ErrUnconfirmed
	}
	return b.Buffer.Write(p)
}
