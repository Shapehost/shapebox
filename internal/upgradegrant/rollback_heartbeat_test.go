package upgradegrant

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func TestRollbackHeartbeatConfirmation(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	r := RollbackHeartbeatRegistration{
		Node: strings.Repeat("a", 32), Certificate: [32]byte{1}, Expires: now.Add(time.Hour), Sequence: 4,
		Generation: strings.Repeat("1", 64), SourceGeneration: strings.Repeat("2", 64),
		Binding: ReplayBinding{
			FromReceiptSHA256: strings.Repeat("3", 64), PlanSHA256: strings.Repeat("4", 64),
			AuthorizationSHA256: strings.Repeat("5", 64),
		},
		IssuerHeadSHA256: strings.Repeat("6", 64), RollbackIntentSHA256: strings.Repeat("7", 64),
		Intent: now.Add(-time.Minute), RollbackIntent: now,
	}
	id := strings.Repeat("f", 32)
	c := RollbackHeartbeatConfirmation{Registration: r, Invocation: id, AcceptedAt: now.Add(time.Second)}
	// Independently encoded version 1 JSON, including the original nested
	// fields, certificate byte array, UTC times and no trailing newline.
	want, ok := c.OperatorArchive()
	digest := sha256.Sum256(want)
	if !ok || hex.EncodeToString(digest[:]) != "b345f444b4b580a2d13dea37812669c291193cf70c86dc9ffeb1a1ef5d4cfe80" {
		t.Fatal("operator archive differs from version 1")
	}
	zone := time.FixedZone("operator", 7200)
	c.Registration.Expires = r.Expires.In(zone)
	c.Registration.Intent = r.Intent.In(zone)
	c.Registration.RollbackIntent = r.RollbackIntent.In(zone)
	c.AcceptedAt = c.AcceptedAt.In(zone)
	if raw, ok := c.OperatorArchive(); !ok || !bytes.Equal(raw, want) {
		t.Fatal("operator archive depends on the local time zone")
	}
	for _, field := range []string{"time", "invocation"} {
		different := c
		if field == "time" {
			different.AcceptedAt = c.AcceptedAt.Add(time.Microsecond)
		} else {
			different.Invocation = strings.Repeat("b", 32)
		}
		if raw, ok := different.OperatorArchive(); !ok || bytes.Equal(raw, want) {
			t.Fatal("archive lost", field)
		}
	}
	if !c.Matches(r, id) {
		t.Fatal("matching authenticated observation refused")
	}
	for name, change := range map[string]func(*RollbackHeartbeatRegistration){
		"node":            func(v *RollbackHeartbeatRegistration) { v.Node = id },
		"certificate":     func(v *RollbackHeartbeatRegistration) { v.Certificate[0]++ },
		"expires":         func(v *RollbackHeartbeatRegistration) { v.Expires = v.Expires.Add(time.Second) },
		"sequence":        func(v *RollbackHeartbeatRegistration) { v.Sequence++ },
		"generation":      func(v *RollbackHeartbeatRegistration) { v.Generation = r.Binding.PlanSHA256 },
		"signed source":   func(v *RollbackHeartbeatRegistration) { v.SourceGeneration = r.Binding.PlanSHA256 },
		"source receipt":  func(v *RollbackHeartbeatRegistration) { v.Binding.FromReceiptSHA256 = r.Generation },
		"plan":            func(v *RollbackHeartbeatRegistration) { v.Binding.PlanSHA256 = r.Generation },
		"grant":           func(v *RollbackHeartbeatRegistration) { v.Binding.AuthorizationSHA256 = r.Generation },
		"head":            func(v *RollbackHeartbeatRegistration) { v.IssuerHeadSHA256 = r.Generation },
		"rollback digest": func(v *RollbackHeartbeatRegistration) { v.RollbackIntentSHA256 = r.Generation },
		"intent":          func(v *RollbackHeartbeatRegistration) { v.Intent = v.Intent.Add(time.Nanosecond) },
		"rollback time":   func(v *RollbackHeartbeatRegistration) { v.RollbackIntent = v.RollbackIntent.Add(time.Nanosecond) },
	} {
		t.Run(name, func(t *testing.T) {
			other := r
			change(&other)
			if !other.Valid() || c.Matches(other, id) {
				t.Fatal("confirmation must bind each registration pin")
			}
			different := c
			different.Registration = other
			if raw, ok := different.OperatorArchive(); !ok || bytes.Equal(raw, want) {
				t.Fatal("archive did not bind the registration")
			}
		})
	}
	if c.Matches(r, strings.Repeat("c", 32)) {
		t.Fatal("confirmation transferred to another restart")
	}
	for _, at := range []time.Time{{}, now.Add(-time.Nanosecond), r.Expires, r.Expires.Add(time.Second)} {
		bad := c
		bad.AcceptedAt = at
		if bad.Matches(r, id) {
			t.Fatal("accepted heartbeat outside the rollback window")
		}
		if raw, ok := bad.OperatorArchive(); ok || raw != nil {
			t.Fatal("archived heartbeat outside the rollback window")
		}
	}
	for _, change := range []func(*RollbackHeartbeatRegistration){
		func(v *RollbackHeartbeatRegistration) { v.Node = "" },
		func(v *RollbackHeartbeatRegistration) { v.Certificate = [32]byte{} },
		func(v *RollbackHeartbeatRegistration) { v.Sequence = 0 },
		func(v *RollbackHeartbeatRegistration) { v.Expires = v.Expires.Add(time.Nanosecond) },
		func(v *RollbackHeartbeatRegistration) { v.SourceGeneration = v.Generation },
		func(v *RollbackHeartbeatRegistration) { v.Generation = "" },
		func(v *RollbackHeartbeatRegistration) { v.SourceGeneration = "" },
		func(v *RollbackHeartbeatRegistration) { v.Binding.FromReceiptSHA256 = "" },
		func(v *RollbackHeartbeatRegistration) { v.Binding.PlanSHA256 = "" },
		func(v *RollbackHeartbeatRegistration) { v.Binding.AuthorizationSHA256 = "" },
		func(v *RollbackHeartbeatRegistration) { v.IssuerHeadSHA256 = "" },
		func(v *RollbackHeartbeatRegistration) { v.RollbackIntentSHA256 = "" },
		func(v *RollbackHeartbeatRegistration) { v.Intent = time.Time{} },
		func(v *RollbackHeartbeatRegistration) { v.RollbackIntent = v.Intent.Add(-time.Nanosecond) },
		func(v *RollbackHeartbeatRegistration) { v.RollbackIntent = v.Expires },
	} {
		bad := c
		change(&bad.Registration)
		if bad.Registration.Valid() || bad.Matches(bad.Registration, id) {
			t.Fatal("matching but invalid registration accepted")
		}
	}
}

func TestParseRollbackCapabilities(t *testing.T) {
	want := strings.Repeat("a", 64)
	id := strings.Repeat("b", 32)
	gen := `"host_generation_sha256":"` + want + `"`
	inv := `"service_invocation_id":"` + id + `"`
	both := gen + "," + inv
	plain := []byte("{" + gen + "}")
	if g, i, ok := ParseQualificationCapabilities(plain); !ok || g != want || i != "" {
		t.Fatal("missing generation or invented invocation")
	}
	if _, _, ok := ParseQualificationCapabilities(append(plain, []byte(strings.Repeat(" ", (16<<10)-len(plain)+1))...)); ok {
		t.Fatal("oversize inventory")
	}
	for _, body := range []string{both, inv + ", " + gen + `,"unrelated":true`} {
		if g, i, ok := ParseRollbackCapabilities([]byte("{" + body + "}")); !ok || g != want || i != id {
			t.Fatal("ordinary heartbeat rejected")
		}
		if g, i, ok := ParseQualificationCapabilities([]byte("{" + body + "}")); !ok || g != want || i != id {
			t.Fatal("restart observation missing")
		}
	}
	for name, body := range map[string]string{
		"missing invocation": gen,
		"missing generation": inv,
		"null invocation":    gen + `,"service_invocation_id":null`,
		"zero invocation":    strings.Replace(both, id, strings.Repeat("0", 32), 1),
		"wrong invocation":   strings.Replace(both, id, strings.ToUpper(id), 1),
		"wrong generation":   strings.Replace(both, want, want[1:], 1),
		"pending":            both + `,"service_upgrade":{"authorization_sha256":"` + want + `","plan_sha256":"` + want + `"}`,
		"null pending":       both + `,"service_upgrade":null`,
		"pending alias":      both + `,"Service-Upgrade":null`,
		"generation alias":   both + `,"HostGenerationSHA256":null`,
		"invocation alias":   both + `,"Service-InvocationID":null`,
		"duplicate":          both + "," + inv,
		"escaped duplicate":  both + "," + strings.Replace(gen, "host", `h\u006fst`, 1),
		"nested duplicate":   both + `,"other":{"k":1,"k":2}`,
		"trailing":           both + "}{",
	} {
		t.Run(name, func(t *testing.T) {
			if g, i, ok := ParseRollbackCapabilities([]byte("{" + body + "}")); ok || g != "" || i != "" {
				t.Fatal("invalid heartbeat produced evidence")
			}
			if body != gen {
				if g, i, ok := ParseQualificationCapabilities([]byte("{" + body + "}")); ok || g != "" || i != "" {
					t.Fatal("invalid inventory produced evidence")
				}
			}
		})
	}
}
