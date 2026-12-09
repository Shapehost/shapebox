package guestexec

import (
	"encoding/json"
	"github.com/shapehost/shapebox/internal/androidops"
	"strings"
	"testing"
)

func androidCommandFixture() Command {
	c := commandFixture()
	c.Version = 2
	c.Argv = nil
	c.Env = nil
	c.Cwd = ""
	c.TimeoutMS = 30000
	c.MaxOutputBytes = MaxOutputBytes
	c.AuthSessionID = strings.Repeat("9", 32)
	c.Android = &androidops.Request{Version: 1, DeviceID: c.MachineID, Action: "describe"}
	return c
}
func TestAndroidCommandRequiresExplicitVersionAndExclusivePayload(t *testing.T) {
	c := androidCommandFixture()
	if e := c.Validate(); e != nil {
		t.Fatal(e)
	}
	for name, mutate := range map[string]func(*Command){
		"legacy": func(c *Command) { c.Version = 1 }, "argv": func(c *Command) { c.Argv = []string{"/bin/true"} },
		"environment": func(c *Command) { c.Env = []string{"A=B"} }, "cwd": func(c *Command) { c.Cwd = "/" },
		"session": func(c *Command) { c.AuthSessionID = "" }, "machine": func(c *Command) { q := *c.Android; q.DeviceID = strings.Repeat("8", 32); c.Android = &q },
		"missing": func(c *Command) { c.Android = nil },
	} {
		t.Run(name, func(t *testing.T) {
			c := androidCommandFixture()
			mutate(&c)
			if c.Validate() == nil {
				t.Fatal("accepted")
			}
		})
	}
}
func TestAndroidCommandHashBindsSessionAndAction(t *testing.T) {
	c := androidCommandFixture()
	base, _ := c.SHA256()
	c.AuthSessionID = strings.Repeat("8", 32)
	h, e := c.SHA256()
	if e != nil || h == base {
		t.Fatal("session not bound", e)
	}
	c = androidCommandFixture()
	q := *c.Android
	q.Action = "list"
	q.Binding = &androidops.Binding{Version: 2, ContainerEpoch: strings.Repeat("e", 64), GuestBootID: "11111111-1111-1111-1111-111111111111", AgentEpoch: strings.Repeat("1", 32), ProfileSHA256: strings.Repeat("2", 64), ContainerID: strings.Repeat("3", 64)}
	c.Android = &q
	h, e = c.SHA256()
	if e != nil || h == base {
		t.Fatal("action not bound", e)
	}
	previous := h
	q.Binding.ContainerEpoch = strings.Repeat("f", 64)
	h, e = c.SHA256()
	if e != nil || h == previous {
		t.Fatal("container incarnation not signed", e)
	}
}
func TestLegacyCommandSerializationOmitsAndroidExtensions(t *testing.T) {
	c := commandFixture()
	raw, e := c.Canonical()
	if e != nil {
		t.Fatal(e)
	}
	var fields map[string]json.RawMessage
	if e = json.Unmarshal(raw, &fields); e != nil {
		t.Fatal(e)
	}
	if fields["android"] != nil || fields["auth_session_id"] != nil {
		t.Fatal("legacy serialization changed")
	}
	c.Version = 2
	if c.Validate() == nil {
		t.Fatal("legacy argv accepted as typed command")
	}
}

func TestAndroidTextPayloadIsSigned(t *testing.T) {
	c := androidCommandFixture()
	c.Android.Action = "text"
	c.Android.DisplayEpoch = strings.Repeat("d", 32)
	c.Android.Binding = &androidops.Binding{Version: 2, ContainerEpoch: strings.Repeat("e", 64), GuestBootID: "11111111-1111-1111-1111-111111111111", AgentEpoch: strings.Repeat("1", 32), ProfileSHA256: strings.Repeat("2", 64), ContainerID: strings.Repeat("3", 64)}
	c.Android.Text = "first"
	first, e := c.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	c.Android.Text = "second"
	second, e := c.SHA256()
	if e != nil || first == second {
		t.Fatal("text not signed", e)
	}
	c.Android.DisplayEpoch = strings.Repeat("f", 32)
	third, e := c.SHA256()
	if e != nil || third == second {
		t.Fatal("display epoch not signed", e)
	}
	c.Argv = []string{"/bin/sh"}
	if c.Validate() == nil {
		t.Fatal("raw argv accepted with text")
	}
}
