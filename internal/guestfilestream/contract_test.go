package guestfilestream

import (
	"strings"
	"testing"
	"time"
)

func contractCommand() Command {
	now := time.Date(2026, 11, 14, 0, 0, 0, 0, time.UTC)
	return Command{Version: Version, Runtime: Runtime{GuestBootID: "11111111-1111-1111-1111-111111111111", AgentEpoch: strings.Repeat("1", 32), ProjectID: strings.Repeat("2", 32), MachineID: strings.Repeat("3", 32), AssignmentID: strings.Repeat("4", 32), StartOperationID: strings.Repeat("5", 32), StartCommandSHA256: strings.Repeat("6", 64), NodeID: "node-1", NodeGenerationSHA256: strings.Repeat("7", 64), MachineGeneration: 1, AssignmentEpoch: 1}, TransferID: strings.Repeat("8", 32), Action: ActionPut, Name: "file.bin", Size: MaxFileBytes, ContentSHA256: strings.Repeat("9", 64), IssuedAt: now, ExpiresAt: now.Add(MaxLifetime)}
}
func TestCommandEpochAndMetadataBounds(t *testing.T) {
	c := contractCommand()
	h, e := c.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	if c.ValidateAt(time.Time{}) == nil {
		t.Fatal("zero clock accepted")
	}
	for _, mutate := range []func(*Command){func(c *Command) { c.Size++ }, func(c *Command) { c.Name = "../file" }, func(c *Command) { c.GuestBootID = "" }, func(c *Command) { c.AgentEpoch = "" }, func(c *Command) { c.ExpiresAt = c.ExpiresAt.Add(time.Second) }} {
		bad := c
		mutate(&bad)
		if bad.Validate() == nil {
			t.Fatal("bad metadata accepted")
		}
	}
	changed := c
	changed.AgentEpoch = strings.Repeat("a", 32)
	other, _ := changed.SHA256()
	if h == other {
		t.Fatal("epoch absent from identity")
	}
}
func TestReceiptActionAndDescriptorBindings(t *testing.T) {
	c := contractCommand()
	h, _ := c.SHA256()
	r := Receipt{Version: Version, TransferID: c.TransferID, CommandSHA256: h, DescriptorSHA256: strings.Repeat("a", 64), State: "committed", CompletedAt: c.IssuedAt}
	if !r.ValidFor(c) {
		t.Fatal("valid receipt rejected")
	}
	r.State = "streamed"
	if r.ValidFor(c) {
		t.Fatal("get receipt accepted for put")
	}
	r.State = "released"
	r.DescriptorSHA256 = "invalid"
	if r.ValidFor(c) {
		t.Fatal("malformed release digest accepted")
	}
}

func TestDiscoveryRequiresObservedEpochsOnlyInResult(t *testing.T) {
	c := contractCommand()
	runtime := c.Runtime
	runtime.GuestBootID = ""
	runtime.AgentEpoch = ""
	d := Discovery{Version: Version, TransferID: c.TransferID, ChallengeID: strings.Repeat("b", 32), Runtime: runtime}
	h, e := d.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	r := DiscoveryResult{Version: Version, Discovery: d, RequestSHA256: h, GuestBootID: c.GuestBootID, AgentEpoch: c.AgentEpoch}
	if !r.ValidFor(d) {
		t.Fatal("valid discovery rejected")
	}
	d.AgentEpoch = c.AgentEpoch
	if d.Validate() == nil {
		t.Fatal("caller invented epoch")
	}
	d.AgentEpoch = ""
	r.RequestSHA256 = strings.Repeat("a", 64)
	if r.ValidFor(d) {
		t.Fatal("challenge response unbound")
	}
}
func TestStatusPreparedAndReceiptPhaseBindings(t *testing.T) {
	c := contractCommand()
	h, _ := c.SHA256()
	d := Descriptor{Version: Version, TransferID: c.TransferID, CommandSHA256: h, Size: c.Size, ContentSHA256: c.ContentSHA256}
	s := Status{Command: c, State: "reserved", Descriptor: &d}
	if !s.ValidFor(c) {
		t.Fatal("expected descriptor refused")
	}
	s.State = "committed"
	if s.ValidFor(c) {
		t.Fatal("committed without receipt")
	}
	s.State = "prepared"
	if !s.ValidFor(c) {
		t.Fatal("prepared refused")
	}
	s.Descriptor = nil
	if s.ValidFor(c) {
		t.Fatal("prepared without digest")
	}
	s.State = "unexpected"
	if s.ValidFor(c) {
		t.Fatal("unknown state")
	}
}

// BRW-83: only the released receipt of a PUT that names its descriptor may
// carry a failure, and only target_exists.
func TestReceiptFailureBinding(t *testing.T) {
	c := contractCommand()
	h, _ := c.SHA256()
	ok := Receipt{Version: Version, TransferID: c.TransferID, CommandSHA256: h, DescriptorSHA256: strings.Repeat("a", 64), State: "released", CompletedAt: c.IssuedAt, Failure: FailureTargetExists}
	if !ok.ValidFor(c) {
		t.Fatal("refused receipt rejected")
	}
	for name, mutate := range map[string]func(*Receipt){
		"other failure":  func(r *Receipt) { r.Failure = "target_missing" },
		"committed":      func(r *Receipt) { r.State = "committed" },
		"no descriptor":  func(r *Receipt) { r.DescriptorSHA256 = "" },
		"capital":        func(r *Receipt) { r.Failure = "TARGET_EXISTS" },
		"trailing space": func(r *Receipt) { r.Failure = FailureTargetExists + " " },
	} {
		bad := ok
		mutate(&bad)
		if bad.ValidFor(c) {
			t.Fatal(name, "accepted")
		}
	}
	get := c
	get.Action, get.Size, get.ContentSHA256, get.MaxBytes = ActionGet, 0, "", MaxFileBytes
	gh, _ := get.SHA256()
	streamed := ok
	streamed.CommandSHA256 = gh
	if streamed.ValidFor(get) {
		t.Fatal("GET receipt with a failure accepted")
	}
	streamed.State = "streamed"
	if streamed.ValidFor(get) {
		t.Fatal("streamed receipt with a failure accepted")
	}
}
