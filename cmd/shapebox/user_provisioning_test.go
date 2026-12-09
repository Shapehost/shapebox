package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestUserProvisioningRejectsSecretFlagsAndInvalidTargets(t *testing.T) {
	for _, args := range [][]string{{"user-create", "--password", "secret-must-not-echo"}, {"user-create", "--request", "new"}, {"admin-users", "--spec-stdin"}, {"member-set", "--request", "m", "--spec-stdin", "--project", "p"}, {"project-create", "--request", "p", "--spec-stdin", "--user", "x"}, {"user-disable", "--request", "d", "--spec-stdin"}, {"user-disable", "--request", "d", "--spec-stdin", "--user", "x", "--project", "p"}, {"user-disable", "--user", "x", "--spec-stdin"}, {"user-disable", "--request", "d", "--user", "x"}} {
		var out bytes.Buffer
		e := userCommandInput(args, strings.NewReader("{}"), &out)
		if e == nil || strings.Contains(e.Error(), "secret-must-not-echo") || out.Len() != 0 {
			t.Fatal("invalid flags accepted/leaked", e)
		}
	}
}
