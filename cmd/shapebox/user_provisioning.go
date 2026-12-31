package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"github.com/shapehost/shapebox/internal/userclient"
	"io"
	"os"
	"path/filepath"
	"time"
)

func provisioningCommand(action string) bool {
	switch action {
	case "admin-users", "admin-projects", "project-members", "user-create", "user-disable", "project-create", "member-set", "member-remove", "member-set-receipt", "member-remove-receipt":
		return true
	}
	return false
}
func userProvisioningCommand(args []string, input io.Reader, out io.Writer) error {
	action := args[0]
	f := flag.NewFlagSet("user "+action, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	origin := f.String("origin", "", "control plane HTTPS origin")
	home, _ := os.UserHomeDir()
	state := f.String("state-dir", filepath.Join(home, ".shapebox"), "private session profile")
	ca := f.String("ca-file", "", "custom TLS CA")
	dev := f.Bool("dev-loopback", false, "explicit loopback development HTTP")
	name := f.String("request", "", "stable request name")
	project := f.String("project", "", "project ID")
	user := f.String("user", "", "user ID")
	stdin := f.Bool("spec-stdin", false, "bounded JSON; user-create includes one-shot password")
	read := action == "admin-users" || action == "admin-projects" || action == "project-members"
	var after string
	if read {
		f.Func("after", "exclusive last entry ID from a truncated inventory", func(value string) error {
			if after != "" || !userclient.ValidProvisionCursor(value) {
				return errors.New("invalid inventory cursor")
			}
			after = value
			return nil
		})
	}
	if f.Parse(args[1:]) != nil || f.NArg() != 0 {
		return errors.New("invalid provisioning flags")
	}
	member := action == "member-set" || action == "member-remove" || action == "member-set-receipt" || action == "member-remove-receipt"
	if read && (*stdin || *name != "" || *user != "") || !read && (!*stdin || *name == "") {
		return errors.New("inventory accepts connection flags. Changes and receipt lookups require --request and --spec-stdin")
	}
	if (member || action == "project-members") != (*project != "") || (member || action == "user-disable") != (*user != "") {
		return errors.New("project and user flags must match provisioning command")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var raw []byte
	if *stdin {
		var e error
		raw, e = readBoundedInput(ctx, input, 65537)
		if e != nil || len(raw) > 65536 {
			return errors.New("provisioning input exceeds bound or cannot be read")
		}
	}
	c, e := userclient.Open(userclient.Config{Origin: *origin, StateDirectory: *state, CAFile: *ca, DevLoopback: *dev})
	if e != nil {
		return e
	}
	defer c.Close()
	var result json.RawMessage
	if read {
		result, e = c.ProvisionInventoryPage(ctx, action, *project, after)
	} else {
		result, e = c.Provision(ctx, *name, action, *project, *user, raw)
	}
	if e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(result)
}
