package guestdesktop

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func fixture() Identity {
	return Identity{Runtime: Runtime{ProjectID: strings.Repeat("a", 32), MachineID: strings.Repeat("b", 32), AssignmentID: strings.Repeat("c", 32), StartOperationID: strings.Repeat("d", 32), StartCommandSHA256: strings.Repeat("e", 64), NodeID: "node-1", NodeGenerationSHA256: strings.Repeat("f", 64), MachineGeneration: 1, AssignmentEpoch: 1}, Policy: FixedPolicy(), Epochs: Epochs{"11111111-1111-1111-1111-111111111111", strings.Repeat("1", 32), strings.Repeat("2", 32)}, SessionID: strings.Repeat("3", 32), AttachmentID: strings.Repeat("4", 32), Mode: ModeView}
}
func TestExactIdentityPolicyAndHash(t *testing.T) {
	i := fixture()
	now := time.Now().UTC()
	o := Open{1, i, now.Add(time.Second)}
	h, e := o.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	for _, change := range []func(*Identity){func(i *Identity) { i.Mode = ModeControl }, func(i *Identity) { i.DesktopEpoch = strings.Repeat("5", 32) }, func(i *Identity) { i.AssignmentEpoch++ }, func(i *Identity) { i.AttachmentID = strings.Repeat("6", 32) }} {
		v := o
		change(&v.Identity)
		other, e := v.SHA256()
		if e != nil || other == h {
			t.Fatal("identity not bound", e)
		}
	}
	r := Renew{1, i, o.ExpiresAt}
	rh, e := r.SHA256()
	if e != nil || rh == h {
		t.Fatal("renew/open confusion", e)
	}
	for _, change := range []func(*Identity){func(i *Identity) { i.Mode = "admin" }, func(i *Identity) { i.Width++ }, func(i *Identity) { i.PolicyID = "other" }, func(i *Identity) { i.GuestBootID = "invented" }, func(i *Identity) { i.SessionID = strings.Repeat("A", 32) }} {
		v := i
		change(&v)
		if v.Validate() == nil {
			t.Fatal("invalid identity")
		}
	}
	raw, _ := json.Marshal(o)
	var replay Open
	if json.Unmarshal(raw, &replay) != nil {
		t.Fatal("roundtrip")
	}
	if got, _ := replay.SHA256(); got != h {
		t.Fatal("roundtrip hash")
	}
}
func TestLeaseBoundsAndDiscoveryBinding(t *testing.T) {
	i := fixture()
	now := time.Now().UTC()
	for _, duration := range []time.Duration{-1, 0, MaxLease + 1} {
		if (Open{1, i, now.Add(duration)}).Request().ValidAt(now) {
			t.Fatal("lease bound", duration)
		}
	}
	if !(Open{1, i, now.Add(MaxLease)}).Request().ValidAt(now) {
		t.Fatal("exact limit")
	}
	d := Discovery{Version: 1, Runtime: i.Runtime, Policy: i.Policy, SessionID: i.SessionID, ChallengeID: strings.Repeat("7", 32), Mode: i.Mode}
	h, _ := d.SHA256()
	r := DiscoveryResult{Version: 1, Discovery: d, RequestSHA256: h, Epochs: i.Epochs}
	if !r.ValidFor(d) {
		t.Fatal("valid discovery")
	}
	d.ChallengeID = strings.Repeat("8", 32)
	if r.ValidFor(d) {
		t.Fatal("challenge replay")
	}
}

func TestAndroidPolicyIsExplicitAndHashBound(t *testing.T) {
	legacy := fixture()
	before, e := hash(legacy, legacy.Validate())
	if e != nil {
		t.Fatal(e)
	}
	native := legacy
	native.Policy = AndroidPolicy()
	after, e := hash(native, native.Validate())
	if e != nil || after == before {
		t.Fatal("native policy not bound", e)
	}
	for _, bad := range []Policy{{PolicyID, 720, 1280, PixelFormat}, {AndroidPolicy().PolicyID, 1280, 800, PixelFormat}, {AndroidPolicy().PolicyID, 720, 1280, "other"}} {
		if bad.Validate() == nil {
			t.Fatal("mixed policy accepted", bad)
		}
	}
	if FixedPolicy() != (Policy{PolicyID, 1280, 800, PixelFormat}) {
		t.Fatal("legacy policy changed")
	}
}

func TestAndroidLandscapePolicyIsExplicitAndBounded(t *testing.T) {
	p := AndroidLandscapePolicy()
	if p.Validate() != nil || !p.IsAndroid() {
		t.Fatal("landscape rejected")
	}
	p.PolicyID = AndroidPolicy().PolicyID
	if p.Validate() == nil {
		t.Fatal("silent portrait resize accepted")
	}
	p = AndroidLandscapePolicy()
	p.Width = 1920
	if p.Validate() == nil {
		t.Fatal("arbitrary size accepted")
	}
}
