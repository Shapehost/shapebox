package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ccycv/agents-cloud/internal/userclient"
)

func userCommand(args []string, out io.Writer) error { return userCommandInput(args, os.Stdin, out) }
func userCommandInput(args []string, input io.Reader, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: vmctl user login|logout|session|projects|templates|machines|create|start|stop|delete|operation|watch [flags]")
	}
	action := args[0]
	switch action {
	case "login", "logout", "session", "projects", "templates", "machines", "create", "start", "stop", "delete", "operation", "watch":
	default:
		return errors.New("unknown user command")
	}
	flags := flag.NewFlagSet("user "+action, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	origin := flags.String("origin", "", "control plane HTTPS origin")
	home, _ := os.UserHomeDir()
	state := flags.String("state-dir", filepath.Join(home, ".agents-cloud-user"), "private user client state directory")
	ca := flags.String("ca-file", "", "custom CA PEM")
	dev := flags.Bool("dev-loopback", false, "allow literal loopback HTTP only")
	project := flags.String("project", "", "project ID")
	template := flags.String("template", "", "template ID for create")
	machine := flags.String("machine", "", "machine ID")
	operation := flags.String("operation", "", "operation ID")
	request := flags.String("request", "", "stable local request name; reuse for exact retries")
	email := flags.String("email", "", "login email")
	passwordStdin := flags.Bool("password-stdin", false, "read password from redirected standard input, never arguments")
	timeout := flags.Duration("timeout", 2*time.Minute, "bounded command duration, maximum 30m")
	interval := flags.Duration("interval", 3*time.Second, "operation watch polling interval 1s..30s")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 {
		return errors.New("invalid user command flags")
	}
	if *timeout < time.Second || *timeout > 30*time.Minute {
		return errors.New("timeout must be 1s..30m")
	}
	if action != "login" && (*email != "" || *passwordStdin) {
		return errors.New("login flags only apply to login")
	}
	if action == "login" && (!*passwordStdin || *email == "") {
		return errors.New("login requires --email and --password-stdin; redirect password input")
	}
	c, e := userclient.Open(userclient.Config{Origin: *origin, StateDirectory: *state, CAFile: *ca, DevLoopback: *dev})
	if e != nil {
		return e
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	print := func(data json.RawMessage) error {
		var formatted any
		if json.Unmarshal(data, &formatted) != nil {
			return errors.New("invalid API result")
		}
		encoder := json.NewEncoder(out)
		encoder.SetIndent("", "  ")
		return encoder.Encode(formatted)
	}
	switch action {
	case "login":
		if file, ok := input.(*os.File); ok {
			info, e := file.Stat()
			if e != nil {
				return errors.New("cannot inspect password input")
			}
			if info.Mode()&os.ModeCharDevice != 0 {
				return errors.New("redirect password input; terminal password echo is not allowed")
			}
		}
		data, e := readPassword(ctx, input)
		if e != nil {
			return errors.New("password input failed or timed out")
		}
		if len(data) > 1026 {
			return errors.New("password input exceeds bound")
		}
		password := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
		if strings.ContainsAny(password, "\r\n") {
			return errors.New("password input must contain one line")
		}
		if e = c.Login(ctx, *email, password); e != nil {
			return e
		}
		_, e = fmt.Fprintln(out, "Signed in. Session saved in private local state.")
		return e
	case "session":
		data, e := c.Session(ctx)
		if e != nil {
			return e
		}
		return print(data)
	case "logout":
		if e = c.Logout(ctx); e != nil {
			return e
		}
		_, e = fmt.Fprintln(out, "Signed out. Local session cleared.")
		return e
	case "projects", "templates", "machines", "operation":
		data, e := c.Get(ctx, *project, action, *operation)
		if e != nil {
			return e
		}
		return print(data)
	case "watch":
		return c.Watch(ctx, *project, *operation, *interval, print)
	default:
		target := *machine
		if action == "create" {
			target = *template
		}
		data, e := c.Mutate(ctx, *request, *project, action, target)
		if e != nil {
			return e
		}
		return print(data)
	}
}

func readPassword(ctx context.Context, input io.Reader) ([]byte, error) {
	type result struct {
		data []byte
		err  error
	}
	done := make(chan result, 1)
	go func() { data, e := io.ReadAll(io.LimitReader(input, 1027)); done <- result{data, e} }()
	select {
	case r := <-done:
		return r.data, r.err
	case <-ctx.Done():
		if closer, ok := input.(io.Closer); ok {
			closer.Close()
		}
		return nil, ctx.Err()
	}
}
