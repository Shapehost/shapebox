package upgradegrant

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func checkCoordinationWire[T comparable](t *testing.T, parse func([]byte) (T, bool), want T, field string, extra ...string) {
	t.Helper()
	raw, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := parse(raw); !ok || !reflect.DeepEqual(got, want) {
		t.Fatal("canonical value refused or changed")
	}
	body := string(raw)
	key := `"` + field + `":`
	if !strings.HasPrefix(body, "{"+key) {
		t.Fatal("unexpected canonical field order")
	}
	var zero T
	bad := []string{
		"", "null", "{}", body + "\n", " " + body, body + body, body[:len(body)-1],
		`{"extra":false,` + body[1:], `{` + key + `null,` + body[1:],
		strings.Replace(body, key, strings.ToUpper(key), 1),
		body + strings.Repeat(" ", 16<<10),
	}
	for i, sample := range append(bad, extra...) {
		if got, ok := parse([]byte(sample)); ok || got != zero {
			t.Fatalf("invalid wire sample %d yielded evidence", i)
		}
	}
}

func TestCoordinationRegistration(t *testing.T) {
	f, r := coordinationFixtures()
	for _, reg := range []CoordinationRegistration{{Forward: &f}, {Rollback: &r}} {
		if reg.Node() != f.Node {
			t.Fatal("wrong routing node")
		}
		key := "forward"
		if reg.Rollback != nil {
			key = "rollback"
		}
		wire, err := json.Marshal(reg)
		if err != nil {
			t.Fatal(err)
		}
		body := string(wire)
		checkCoordinationWire(t, ParseCoordinationRegistration, reg, key,
			strings.Replace(body, `"Node":`, `"node":`, 1),
			strings.Replace(body, `"Sequence":`, `"Sequence":1,"Sequence":`, 1),
			strings.Replace(body, `"Certificate":[`, `"Certificate":[0,`, 1),
			strings.Replace(body, `"Certificate":[`, `"Certificate":[null,`, 1),
			strings.Replace(body, `"Sequence":3`, `"Sequence":0`, 1),
		)
	}
	for _, bad := range []CoordinationRegistration{{Forward: &f, Rollback: &r}, {Forward: &HeartbeatRegistration{}}, {Rollback: &RollbackHeartbeatRegistration{}}} {
		raw, err := json.Marshal(bad)
		if err != nil {
			t.Fatal(err)
		}
		if got, ok := ParseCoordinationRegistration(raw); ok || got != (CoordinationRegistration{}) || bad.Valid() || bad.Node() != "" {
			t.Fatal("invalid registration routed")
		}
	}
}

func TestCoordinationPoll(t *testing.T) {
	id, inv := strings.Repeat("a", 32), strings.Repeat("b", 32)
	checkCoordinationWire(t, ParseCoordinationPoll, CoordinationPoll{ID: id}, "id",
		`{"id":"`+id+`","invocation":null}`, `{"id":"`+id+`","invocation":""}`)
	checkCoordinationWire(t, ParseCoordinationPoll, CoordinationPoll{ID: id, Invocation: inv}, "id",
		`{"invocation":"`+inv+`","id":"`+id+`"}`)
	for _, bad := range []string{"", id[:31], id + "0", strings.ToUpper(id), strings.Repeat("0", 32), strings.Repeat("x", 32)} {
		if (CoordinationPoll{ID: bad}).Valid() || (CoordinationResult{ID: bad}).Valid() || bad != "" && (CoordinationPoll{ID: id, Invocation: bad}).Valid() {
			t.Fatal("malformed handle or invocation accepted")
		}
	}
}

func TestCoordinationResult(t *testing.T) {
	f, r := coordinationFixtures()
	id := strings.Repeat("e", 32)
	forward := HeartbeatConfirmation{Attempt: f.HeartbeatAttempt, AcceptedAt: f.Intent.Add(time.Second)}
	rollback := RollbackHeartbeatConfirmation{Registration: r, Invocation: strings.Repeat("f", 32), AcceptedAt: r.RollbackIntent.Add(time.Second)}
	checkCoordinationWire(t, ParseCoordinationResult, CoordinationResult{ID: id}, "id",
		`{"id":"`+id+`","forward":null}`, `{"id":"`+id+`","rollback":null}`)
	checkCoordinationWire(t, ParseCoordinationResult, CoordinationResult{ID: id, Forward: &forward}, "id")
	checkCoordinationWire(t, ParseCoordinationResult, CoordinationResult{ID: id, Rollback: &rollback}, "id")
	staleForward, staleRollback := forward, rollback
	staleForward.AcceptedAt = f.Expires
	staleRollback.AcceptedAt = r.Intent
	for _, bad := range []CoordinationResult{{ID: id, Forward: &forward, Rollback: &rollback}, {ID: id, Forward: &staleForward}, {ID: id, Rollback: &staleRollback}} {
		raw, err := json.Marshal(bad)
		if err != nil {
			t.Fatal(err)
		}
		if got, ok := ParseCoordinationResult(raw); ok || got != (CoordinationResult{}) || bad.Valid() {
			t.Fatal("invalid result admitted")
		}
	}
}

func coordinationFixtures() (HeartbeatRegistration, RollbackHeartbeatRegistration) {
	intent := time.Unix(1_800_000_000, 0).UTC()
	f := HeartbeatRegistration{
		HeartbeatAttempt: HeartbeatAttempt{
			Node: strings.Repeat("a", 32), Certificate: [32]byte{1}, Expires: intent.Add(time.Hour), Sequence: 3,
			Generation: strings.Repeat("1", 64), Pending: Pending{Authorization: strings.Repeat("2", 64), Plan: strings.Repeat("3", 64)},
		},
		Intent: intent, SourceGeneration: strings.Repeat("4", 64), TargetManifest: strings.Repeat("5", 64), TargetHelper: strings.Repeat("6", 64),
	}
	r := RollbackHeartbeatRegistration{
		Node: f.Node, Certificate: f.Certificate, Expires: f.Expires, Sequence: f.Sequence, Generation: f.Generation, SourceGeneration: f.SourceGeneration,
		Binding:          ReplayBinding{FromReceiptSHA256: strings.Repeat("7", 64), PlanSHA256: f.Pending.Plan, AuthorizationSHA256: f.Pending.Authorization},
		IssuerHeadSHA256: strings.Repeat("8", 64), RollbackIntentSHA256: strings.Repeat("9", 64), Intent: intent, RollbackIntent: intent.Add(time.Minute),
	}
	return f, r
}
