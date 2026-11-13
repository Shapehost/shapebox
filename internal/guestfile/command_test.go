package guestfile

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func sampleCommand() Command {
	now := time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)
	return Command{Version: 1, FileID: strings.Repeat("1", 32), ProjectID: strings.Repeat("2", 32), MachineID: strings.Repeat("3", 32), AssignmentID: strings.Repeat("4", 32), StartOperationID: strings.Repeat("5", 32), StartCommandSHA256: strings.Repeat("6", 64), NodeID: "node-a", NodeGenerationSHA256: strings.Repeat("7", 64), MachineGeneration: 1, AssignmentEpoch: 1, Action: ActionPut, Name: "sample.bin", Size: 3, ContentSHA256: ContentHash([]byte{0, 1, 255}), Data: []byte{0, 1, 255}, TimeoutMS: 3000, IssuedAt: now, ExpiresAt: now.Add(CommandLifetime)}
}
func TestFileSizeAndSingleFrameBounds(t *testing.T) {
	for _, size := range []int{0, MaxFileBytes, MaxFileBytes + 1} {
		c := sampleCommand()
		c.Data = bytes.Repeat([]byte{255}, size)
		c.Size = size
		c.ContentSHA256 = ContentHash(c.Data)
		e := c.Validate()
		if (e == nil) != (size <= MaxFileBytes) {
			t.Fatal(size, e)
		}
		if e != nil {
			continue
		}
		raw, e := c.Canonical()
		if e != nil {
			t.Fatal(e)
		}
		wrapped, _ := json.Marshal(map[string]any{"version": 1, "id": strings.Repeat("f", 32), "method": "file", "file": json.RawMessage(raw)})
		if len(wrapped) > 65536 {
			t.Fatal("request frame overflow", len(wrapped))
		}
		get := c
		get.Action = ActionGet
		get.Size = 0
		get.ContentSHA256 = ""
		get.Data = nil
		hash, _ := get.SHA256()
		r := Result{Version: 1, FileID: get.FileID, CommandSHA256: hash, Status: "completed", Size: size, Data: c.Data, ContentSHA256: ContentHash(c.Data), StartedAt: c.IssuedAt, CompletedAt: c.IssuedAt.Add(time.Second)}
		if e = r.ValidateFor(get); e != nil {
			t.Fatal(e)
		}
		wrapped, _ = json.Marshal(map[string]any{"version": 1, "file": r})
		if len(wrapped) > 65536 {
			t.Fatal("result frame overflow")
		}
	}
}
func TestFlatNamesAndActionContract(t *testing.T) {
	for _, name := range []string{"", ".", "..", ".hidden", "../x", "a/b", "a\\b", "a\x00b", "a b", "é", strings.Repeat("a", 129)} {
		c := sampleCommand()
		c.Name = name
		if c.Validate() == nil {
			t.Fatal("unsafe name accepted", name)
		}
	}
	for _, name := range []string{"a", "file_1.bin", "a-b", strings.Repeat("a", 128)} {
		if !ValidName(name) {
			t.Fatal(name)
		}
	}
	mutations := []func(*Command){func(c *Command) { c.Action = "overwrite" }, func(c *Command) { c.Size++ }, func(c *Command) { c.ContentSHA256 = strings.Repeat("0", 64) }, func(c *Command) { c.Action = ActionGet }, func(c *Command) { c.TimeoutMS = 0 }, func(c *Command) { c.TimeoutMS = MaxTimeoutMS + 1 }, func(c *Command) { c.MachineGeneration = 0 }, func(c *Command) { c.AssignmentEpoch = 0 }, func(c *Command) { c.ExpiresAt = c.IssuedAt.Add(CommandLifetime + time.Second) }}
	for i, change := range mutations {
		c := sampleCommand()
		change(&c)
		if c.Validate() == nil {
			t.Fatal("invalid command accepted", i)
		}
	}
}
func TestCanonicalIdentityAndHistoricalExpiry(t *testing.T) {
	c := sampleCommand()
	hash, e := c.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	copy := c
	copy.IssuedAt = copy.IssuedAt.In(time.FixedZone("other", 7200))
	copy.ExpiresAt = copy.ExpiresAt.In(time.FixedZone("other", 7200))
	same, e := copy.SHA256()
	if e != nil || same != hash {
		t.Fatal("timezone changes identity")
	}
	if c.ValidateAt(c.ExpiresAt) == nil || c.ValidateAt(c.IssuedAt.Add(-6*time.Second)) == nil {
		t.Fatal("invalid freshness accepted")
	}
	if c.Validate() != nil {
		t.Fatal("historical command cannot be recovered")
	}
	if !c.PayloadExpiresAt().Equal(c.ExpiresAt.Add(15 * time.Minute)) {
		t.Fatal("TTL origin changed")
	}
	for _, mutate := range []func(*Command){func(c *Command) { c.FileID = strings.Repeat("a", 32) }, func(c *Command) { c.ProjectID = strings.Repeat("a", 32) }, func(c *Command) { c.MachineID = strings.Repeat("a", 32) }, func(c *Command) { c.AssignmentID = strings.Repeat("a", 32) }, func(c *Command) { c.StartOperationID = strings.Repeat("a", 32) }, func(c *Command) { c.StartCommandSHA256 = strings.Repeat("a", 64) }, func(c *Command) { c.NodeID = "node-b" }, func(c *Command) { c.NodeGenerationSHA256 = strings.Repeat("a", 64) }, func(c *Command) { c.MachineGeneration++ }, func(c *Command) { c.AssignmentEpoch++ }, func(c *Command) { c.Name = "other" }, func(c *Command) { c.TimeoutMS++ }, func(c *Command) { c.IssuedAt = c.IssuedAt.Add(time.Second) }, func(c *Command) { c.ExpiresAt = c.ExpiresAt.Add(-time.Second) }} {
		other := c
		mutate(&other)
		changed, e := other.SHA256()
		if e != nil || changed == hash {
			t.Fatal("authority field not bound", e)
		}
	}
	c.Data = nil
	c.Size = 0
	c.ContentSHA256 = ContentHash(nil)
	a, _ := c.Canonical()
	c.Data = []byte{}
	b, _ := c.Canonical()
	if !bytes.Equal(a, b) {
		t.Fatal("empty payload encoding differs")
	}
}
func TestResultBindingAndPrivacy(t *testing.T) {
	c := sampleCommand()
	hash, _ := c.SHA256()
	r := Result{Version: 1, FileID: c.FileID, CommandSHA256: hash, Status: "completed", Size: c.Size, ContentSHA256: c.ContentSHA256, StartedAt: c.IssuedAt, CompletedAt: c.IssuedAt.Add(time.Second)}
	if e := r.ValidateFor(c); e != nil {
		t.Fatal(e)
	}
	r.Data = c.Data
	if r.ValidateFor(c) == nil {
		t.Fatal("put receipt retained content")
	}
	r.Data = nil
	r.ContentSHA256 = strings.Repeat("f", 64)
	if r.ValidateFor(c) == nil {
		t.Fatal("wrong content digest accepted")
	}
	for _, status := range []string{"unknown", "rejected"} {
		r = Result{Version: 1, FileID: c.FileID, CommandSHA256: hash, Status: status, ErrorCode: "result_expired", CompletedAt: c.ExpiresAt.Add(ResultLifetime)}
		if e := r.ValidateFor(c); e != nil {
			t.Fatal(e)
		}
		r.Data = []byte("secret")
		if r.ValidateFor(c) == nil {
			t.Fatal("failure leaked content")
		}
		r.Data = nil
		r.ErrorCode = "raw guest private error"
		if r.ValidateFor(c) == nil {
			t.Fatal("unbounded error accepted")
		}
	}
	r = Result{Version: 1, FileID: c.FileID, CommandSHA256: hash, Status: "rejected", ErrorCode: "already_exists", CompletedAt: c.IssuedAt}
	r.FileID = strings.Repeat("b", 32)
	if r.ValidateFor(c) == nil {
		t.Fatal("foreign result accepted")
	}
}
