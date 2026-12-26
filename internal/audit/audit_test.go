package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/telemetry"
)

func goldenRow() Row {
	return Row{Seq: 7, EventID: "0123456789abcdef0123456789abcdef", Schema: 1, OccurredAt: time.UnixMicro(1795000000123456), ActorKind: "user", ActorID: "user-1", AuthnMethod: "session", AuthSessionID: "sess-1", NodeCertFingerprint: []byte{}, PlatformAdmin: true, Action: "node.revoke", Outcome: "succeeded", ReasonCode: "compromised", TargetKind: "node", TargetID: "node-9", RequestID: "req-1", Details: []byte(`{"a":1,"b":"x"}`)}
}

// The golden vector was computed by an independent implementation of design
// §2.4 (length-prefixed fields in fixed order, SHA-256 over the domain,
// canonical row and prev_hash). Changing the encoding breaks every chain.
func TestCanonicalGoldenVector(t *testing.T) {
	prev := make([]byte, 32)
	for i := range prev {
		prev[i] = byte(i)
	}
	r := goldenRow()
	if got := hex.EncodeToString(Hash(r, prev)); got != "f3105f17064ea183fc8984dd4c27b958f9fd8377f26d5117456b20ce710d00e7" {
		t.Fatal("row hash", got)
	}
	sum := sha256.Sum256(Canonical(r))
	if got := hex.EncodeToString(sum[:]); got != "95eab9b5927e1ba765654f0b6c9a9332c732d7941a6cd9e0b7152b995d955e29" {
		t.Fatal("canonical", got)
	}
	// The timestamp is microseconds in UTC: a zone does not change it.
	r.OccurredAt = r.OccurredAt.In(time.FixedZone("x", 3*3600))
	if !bytes.Equal(Hash(r, prev), Hash(goldenRow(), prev)) {
		t.Fatal("time zone changed the hash")
	}
}

// Every field, and prev_hash, is bound into the hash; moving bytes between
// adjacent fields changes it (length prefixes).
func TestHashBindsEveryField(t *testing.T) {
	prev := make([]byte, 32)
	base := Hash(goldenRow(), prev)
	mutations := map[string]func(*Row){
		"seq":         func(r *Row) { r.Seq++ },
		"event_id":    func(r *Row) { r.EventID = strings.Repeat("f", 32) },
		"schema":      func(r *Row) { r.Schema = 2 },
		"occurred_at": func(r *Row) { r.OccurredAt = r.OccurredAt.Add(time.Microsecond) },
		"actor_kind":  func(r *Row) { r.ActorKind = "node" },
		"actor_id":    func(r *Row) { r.ActorID = "user-2" },
		"authn":       func(r *Row) { r.AuthnMethod = "password" },
		"session":     func(r *Row) { r.AuthSessionID = "" },
		"fingerprint": func(r *Row) { r.NodeCertFingerprint = make([]byte, 32) },
		"admin":       func(r *Row) { r.PlatformAdmin = false },
		"action":      func(r *Row) { r.Action = "node.revokf" },
		"outcome":     func(r *Row) { r.Outcome = "refused" },
		"reason":      func(r *Row) { r.ReasonCode = "" },
		"project":     func(r *Row) { r.ProjectID = "p" },
		"target_kind": func(r *Row) { r.TargetKind = "user" },
		"target_id":   func(r *Row) { r.TargetID = "node-8" },
		"operation":   func(r *Row) { r.OperationID = "o" },
		"request":     func(r *Row) { r.RequestID = "req-2" },
		"details":     func(r *Row) { r.Details = []byte(`{"a":2,"b":"x"}`) },
		"shift":       func(r *Row) { r.ActorID, r.AuthnMethod = "user-1s", "ession" },
	}
	for name, m := range mutations {
		r := goldenRow()
		m(&r)
		if bytes.Equal(Hash(r, prev), base) {
			t.Fatal("hash does not bind", name)
		}
	}
	other := make([]byte, 32)
	other[31] = 1
	if bytes.Equal(Hash(goldenRow(), other), base) {
		t.Fatal("hash does not bind prev_hash")
	}
	// Domain separation: the row hash is not the plain SHA-256 of the
	// canonical bytes and prev_hash.
	plain := sha256.Sum256(append(Canonical(goldenRow()), prev...))
	if bytes.Equal(plain[:], base) {
		t.Fatal("no domain separation")
	}
}

func TestCanonicalJSON(t *testing.T) {
	for in, want := range map[string]string{
		`{"b":1, "a":"x"}`:                    `{"a":"x","b":1}`,
		`{"z":{"y":true,"x":null},"a":[2,1]}`: `{"a":[2,1],"z":{"x":null,"y":true}}`,
		`{"s":"q\"\\\n\u0001/é"}`:             `{"s":"q\"\\\n\u0001/é"}`,
		`{"n":-9007199254740991}`:             `{"n":-9007199254740991}`,
		// UTF-16 order puts U+1F600 (D83D DE00) before U+FF61; UTF-8 byte
		// order would not.
		`{"｡":1,"😀":2,"a":3}`: `{"a":3,"😀":2,"｡":1}`,
		`{"t":"\t\b\f\r"}`:    `{"t":"\t\b\f\r"}`,
	} {
		got, err := CanonicalJSON([]byte(in))
		if err != nil || string(got) != want {
			t.Fatalf("%s: %s %v, want %s", in, got, err, want)
		}
	}
	for _, in := range []string{`{"n":1.5}`, `{"n":9007199254740992}`, `{"n":1e3}`, `{} {}`, `{`} {
		if _, err := CanonicalJSON([]byte(in)); err == nil {
			t.Fatal("accepted", in)
		}
	}
}

func TestCanonicalJSONSuffix(t *testing.T) {
	r := goldenRow()
	r.Seq, r.PrevHash = 1, make([]byte, sha256.Size)
	r.RowHash = Hash(r, r.PrevHash)
	for _, suffix := range []string{"", " \t\r\n", "!", " \x00", "\xff", "}", " tru", " \"unfinished", " null", "{}"} {
		row := r
		row.Details = append(bytes.Clone(r.Details), suffix...)
		got, err := CanonicalJSON(row.Details)
		v := NewVerifier(1)
		v.Add(row)
		result := v.Finish(1, r.RowHash)
		if suffix == "" || suffix == " \t\r\n" {
			if err != nil || !bytes.Equal(got, r.Details) || result.Result != ResultPassUnanchoredTail {
				t.Errorf("suffix %q changed canonical row or hash: %s %v %+v", suffix, got, err, result)
			}
		} else if err == nil || got != nil || result.Failure == nil || result.Failure.Kind != KindRowInvalid {
			t.Errorf("suffix %q accepted: %s %v %+v", suffix, got, err, result)
		}
	}
}

func validEvent() Event {
	return Admin("user-1", "node.revoke", OutcomeSucceeded).Target("", "node-1").Reason(RevokeCompromised).With("previous_state", "Validating")
}

func TestRegistryRefusals(t *testing.T) {
	ctx := context.Background()
	if _, err := validate(validEvent().fill(ctx)); err != nil {
		t.Fatal(err)
	}
	for name, e := range map[string]Event{
		"unknown action":   func() Event { e := validEvent(); e.Action = "node.explode"; return e }(),
		"wrong outcome":    func() Event { e := validEvent(); e.Outcome = OutcomeAccepted; return e }(),
		"wrong actor":      func() Event { e := validEvent(); e.ActorKind = ActorSystem; return e }(),
		"no actor":         func() Event { e := validEvent(); e.ActorID = ""; return e }(),
		"no target":        validEvent().Target("", ""),
		"unknown reason":   validEvent().Reason("bored"),
		"reason alphabet":  validEvent().Reason("Compromised"),
		"unknown key":      validEvent().With("comment", "x"),
		"wrong type":       validEvent().With("previous_state", 3),
		"free text":        validEvent().With("previous_state", "has space"),
		"quote":            validEvent().With("previous_state", `a"b`),
		"long string":      validEvent().With("previous_state", strings.Repeat("a", 129)),
		"long actor":       Admin(strings.Repeat("u", 129), "node.revoke", OutcomeSucceeded).Target("", "n"),
		"control in id":    Admin("user\n1", "node.revoke", OutcomeSucceeded).Target("", "n"),
		"C1 control in id": Admin("user\u00851", "node.revoke", OutcomeSucceeded).Target("", "n"),
		"invalid UTF-8 id": Admin("user\xff", "node.revoke", OutcomeSucceeded).Target("", "n"),
		"user fingerprint": func() Event { e := validEvent(); e.NodeCertFingerprint = make([]byte, 32); return e }(),
		"bad authn":        func() Event { e := validEvent(); e.AuthnMethod = "magic"; return e }(),
		"node no fp":       Node("node-1", nil, "qualification.accept", OutcomeSucceeded).Target("", "node-1"),
		"node short fp":    Node("node-1", make([]byte, 16), "qualification.accept", OutcomeSucceeded).Target("", "node-1"),
		"int out of range": User("u", "quota.machine.set", OutcomeSucceeded).Target("p", "p").With("machines", int64(1<<53)),
		"bool for int":     User("u", "quota.machine.set", OutcomeSucceeded).Target("p", "p").With("machines", true),
		"string for bool":  User("u", "node.capacity.set", OutcomeSucceeded).Target("", "n").With("maintenance", "true"),
	} {
		if _, err := validate(e.fill(ctx)); !errors.Is(err, ErrInvalidEvent) {
			t.Fatal(name, err)
		}
	}
	if _, err := validate(Admin("user 1", "node.revoke", OutcomeSucceeded).Target("project é", "node 1").fill(ctx)); err != nil {
		t.Fatal("printable identifier refused", err)
	}
	if _, err := validate(Node("node-1", make([]byte, 32), "qualification.accept", OutcomeSucceeded).Target("", "node-1").fill(ctx)); err != nil {
		t.Fatal("node event", err)
	}
}

// Every registry entry is well formed: a dotted action, a target kind the
// table accepts, declared actors and outcomes, and keys in the key alphabet.
func TestRegistryWellFormed(t *testing.T) {
	for action, spec := range Actions {
		if !actionPattern.MatchString(action) || len(action) > 64 || spec.TargetKind == "" || len(spec.Actors) == 0 || len(spec.Outcomes) == 0 {
			t.Fatal(action)
		}
		for k, kind := range spec.Details {
			if !keyPattern.MatchString(k) || kind < String || kind > Bool {
				t.Fatal(action, k)
			}
		}
		if slices.Contains(spec.Outcomes, OutcomeRefused) != (len(spec.RefusalReasons) > 0) {
			t.Fatal(action, "refusal contract")
		}
		for _, r := range slices.Concat(spec.Reasons, spec.RefusalReasons) {
			if !reasonPattern.MatchString(r) || r == "" {
				t.Fatal(action, r)
			}
		}
		if c := spec.Completion; c != nil {
			if len(c.Outcomes) == 0 || slices.Contains(spec.Actors, ActorNode) || slices.Contains(c.Outcomes, OutcomeAccepted) || slices.Contains(c.Outcomes, OutcomeRefused) {
				t.Fatal(action, "completion")
			}
			for k, kind := range c.Details {
				if !keyPattern.MatchString(k) || kind < String || kind > Bool {
					t.Fatal(action, k)
				}
			}
		}
	}
}

// A completion-audited action takes a node event only as its terminal
// outcome, linked to an operation, with the completion details; the user
// admission keeps its own outcomes and details (design §4.1).
func TestCompletionEvents(t *testing.T) {
	ctx := context.Background()
	fp := make([]byte, 32)
	done := Node("node-1", fp, "machine.stop", OutcomeSucceeded).Target("p", "m").Operation("op").With("receipt_sha256", "ab")
	if _, err := validate(done.fill(ctx)); err != nil {
		t.Fatal("completion", err)
	}
	for name, e := range map[string]Event{
		"no operation":         Node("node-1", fp, "machine.stop", OutcomeSucceeded).Target("p", "m").With("receipt_sha256", "ab"),
		"accepted by node":     Node("node-1", fp, "machine.stop", OutcomeAccepted).Target("p", "m").Operation("op"),
		"admission details":    Node("node-1", fp, "machine.delete", OutcomeSucceeded).Target("p", "m").Operation("op").With("stop_operation_id", "x"),
		"user completion":      User("u", "machine.stop", OutcomeSucceeded).Target("p", "m").Operation("op"),
		"user receipt details": User("u", "machine.stop", OutcomeAccepted).Target("p", "m").Operation("op").With("receipt_sha256", "ab"),
		"node, not completion": Node("node-1", fp, "machine.start", OutcomeSucceeded).Target("p", "m").Operation("op"),
		"no fingerprint":       Node("node-1", nil, "machine.stop", OutcomeSucceeded).Target("p", "m").Operation("op"),
	} {
		if _, err := validate(e.fill(ctx)); !errors.Is(err, ErrInvalidEvent) {
			t.Error(name, err)
		}
	}
	if _, err := validate(User("u", "machine.delete", OutcomeAccepted).Target("p", "m").Operation("op").With("stop_operation_id", "x").fill(ctx)); err != nil {
		t.Fatal("admission", err)
	}
}

func TestFillFromContext(t *testing.T) {
	ctx := WithRequest(context.Background(), Request{UserID: "user-1", AuthSessionID: "sess-1", AuthnMethod: AuthnSession})
	e := validEvent().fill(ctx)
	if e.AuthSessionID != "sess-1" || e.AuthnMethod != AuthnSession {
		t.Fatal("request not applied", e)
	}
	// Another actor never inherits the authenticated user's session.
	other := Admin("user-2", "node.revoke", OutcomeSucceeded).Target("", "n").fill(ctx)
	if other.AuthSessionID != "" || other.AuthnMethod != AuthnNone {
		t.Fatal("session applied to another actor", other)
	}
	// The request ID is the response's X-Shapebox-Request value.
	rctx, req := telemetry.NewRequest(ctx)
	if got := validEvent().fill(rctx).RequestID; got != req.ID() || len(got) != 16 {
		t.Fatal("request id", got)
	}
	if got := validEvent().Target("", "n").fill(context.Background()).RequestID; got != "" {
		t.Fatal("request id outside a request", got)
	}
	n := Node("node-1", make([]byte, 32), "qualification.accept", OutcomeSucceeded).fill(ctx)
	if n.AuthnMethod != AuthnNodeMTLS || n.AuthSessionID != "" {
		t.Fatal("node authn", n)
	}
}

// chain builds n valid rows.
func chain(n int) []Row {
	rows := make([]Row, n)
	prev := make([]byte, 32)
	for i := range rows {
		r := goldenRow()
		r.Seq = int64(i + 1)
		r.EventID = strings.Repeat(string("0123456789abcdef"[i%16]), 32)
		r.PrevHash = prev
		r.RowHash = Hash(r, prev)
		rows[i] = r
		prev = r.RowHash
	}
	return rows
}

func verifyRows(rows []Row, from int64, headSeq int64, headHash []byte) Receipt {
	v := NewVerifier(from)
	for _, r := range rows {
		v.Add(r)
	}
	return v.Finish(headSeq, headHash)
}

type tamperCase struct {
	rows    []Row
	headSeq int64
	head    []byte
	seq     int64
	kind    string
}

func TestVerifierDetectsTampering(t *testing.T) {
	rows := chain(6)
	head := rows[5].RowHash
	if r := verifyRows(rows, 1, 6, head); r.Result != ResultPassUnanchoredTail || r.Failure != nil || r.Events != 6 || r.MAC != "unchecked" || r.Anchor != "none" {
		t.Fatal("clean chain", r)
	}
	if r := verifyRows(nil, 1, 0, make([]byte, 32)); r.Result != ResultPassUnanchoredTail {
		t.Fatal("empty chain", r)
	}
	clone := func() []Row {
		out := make([]Row, len(rows))
		copy(out, rows)
		return out
	}
	cases := map[string]tamperCase{}
	edit := clone()
	edit[2].Details = []byte(`{"a":1,"b":"y"}`)
	cases["edit details"] = tamperCase{edit, 6, head, 3, KindHashMismatch}
	reorder := clone()
	reorder[2], reorder[3] = reorder[3], reorder[2]
	reorder[2].Seq, reorder[3].Seq = 3, 4
	cases["reorder"] = tamperCase{reorder, 6, head, 3, KindChainBreak}
	deleted := append(clone()[:2], clone()[3:]...)
	cases["delete middle"] = tamperCase{deleted, 6, head, 3, KindSeqGap}
	cases["truncate tail, head kept"] = tamperCase{clone()[:4], 6, head, 5, KindHeadMismatch}
	// An inserted row re-linked to its predecessor but not re-hashed.
	inserted := clone()
	forged := inserted[2]
	forged.ActorID = "intruder"
	inserted[2] = forged
	cases["replace row keeping hashes"] = tamperCase{inserted, 6, head, 3, KindHashMismatch}
	// A row replaced and re-hashed over its stored prev_hash has a valid hash
	// of its own; only the next row's link shows it.
	rehashed := clone()
	rehashed[2].ActorID = "intruder"
	rehashed[2].RowHash = Hash(rehashed[2], rehashed[2].PrevHash)
	cases["replace and re-hash one row"] = tamperCase{rehashed, 6, head, 4, KindChainBreak}
	// A row linked to the wrong predecessor but hashed consistently.
	relinked := clone()
	relinked[3].PrevHash = rows[1].RowHash
	relinked[3].RowHash = Hash(relinked[3], relinked[3].PrevHash)
	cases["relink and re-hash one row"] = tamperCase{relinked, 6, head, 4, KindChainBreak}
	extra := clone()
	tail := goldenRow()
	tail.Seq, tail.PrevHash = 7, head
	tail.RowHash = Hash(tail, head)
	extra = append(extra, tail)
	cases["append without head"] = tamperCase{extra, 6, head, 7, KindHeadMismatch}
	schema := clone()
	schema[4].Schema = 2
	cases["schema"] = tamperCase{schema, 6, head, 5, KindSchemaUnknown}
	invalid := clone()
	invalid[1].Details = []byte(`{"a":1.5}`)
	cases["invalid details"] = tamperCase{invalid, 6, head, 2, KindRowInvalid}
	cases["head hash"] = tamperCase{clone(), 6, rows[4].RowHash, 6, KindHeadMismatch}
	cases["head behind"] = tamperCase{clone(), 5, rows[4].RowHash, 6, KindHeadMismatch}
	for name, c := range cases {
		r := verifyRows(c.rows, 1, c.headSeq, c.head)
		if r.Result != ResultFail || r.Failure == nil || r.Failure.Seq != c.seq || r.Failure.Kind != c.kind {
			t.Fatalf("%s: %+v %+v", name, r, r.Failure)
		}
	}
	// A partial verification takes the first prev_hash as given.
	if r := verifyRows(rows[3:], 4, 6, head); r.Result != ResultPassUnanchoredTail || r.FirstSeq != 4 {
		t.Fatal("from seq", r)
	}
	if r := verifyRows(rows[3:], 3, 6, head); r.Result != ResultFail || r.Failure.Kind != KindSeqGap {
		t.Fatal("from seq gap", r)
	}
	// jsonb may reorder keys and add spaces; the canonical form is hashed.
	spaced := clone()
	spaced[0].Details = []byte(`{"b": "x", "a": 1}`)
	if r := verifyRows(spaced, 1, 6, head); r.Result != ResultPassUnanchoredTail {
		t.Fatal("jsonb spacing", r)
	}
}

// The host CLI actor is the literal "local" with the local_cli method
// (design §2.1). auth.oidc.unbind takes only that actor; the session
// revocation that goes with it takes the CLI or a user.
func TestOperatorCLIEvents(t *testing.T) {
	ctx := context.Background()
	unbind := OperatorCLI("auth.oidc.unbind", OutcomeSucceeded).Target("", "user-1").With("change_id", "c1")
	if unbind.ActorKind != ActorOperatorCLI || unbind.ActorID != "local" || unbind.AuthnMethod != AuthnLocalCLI {
		t.Fatal("operator CLI event", unbind)
	}
	if _, err := validate(unbind.fill(ctx)); err != nil {
		t.Fatal("unbind", err)
	}
	if e := unbind.fill(WithRequest(ctx, Request{UserID: "local", AuthSessionID: "s", AuthnMethod: AuthnSession})); e.AuthnMethod != AuthnLocalCLI || e.AuthSessionID != "" {
		t.Fatal("a request context changed the CLI event", e)
	}
	for _, e := range []Event{
		User("user-1", "auth.oidc.unbind", OutcomeSucceeded).Target("", "user-1").With("change_id", "c1"),
		OperatorCLI("auth.password.change", OutcomeSucceeded).Target("", "user-1"),
		OperatorCLI("auth.session.revoke_all", OutcomeSucceeded).Target("", "user-1").With("sessions_revoked", "2"),
	} {
		if _, err := validate(e.fill(ctx)); !errors.Is(err, ErrInvalidEvent) {
			t.Fatal("accepted", e, err)
		}
	}
	for _, e := range []Event{
		OperatorCLI("auth.session.revoke_all", OutcomeSucceeded).Target("", "user-1").With("sessions_revoked", int64(2)),
		User("user-1", "auth.session.revoke_all", OutcomeSucceeded).Target("", "user-1").With("sessions_revoked", 0),
	} {
		if _, err := validate(e.fill(ctx)); err != nil {
			t.Fatal("refused", e, err)
		}
	}
}

// SEC-07 S4: suspend and resume are completion-audited, and the idle
// controller suspends as a system actor (design §2.1) with a closed reason
// and the issuer in details. A system actor never takes a request's session,
// and is refused for an action that does not name it.
func TestSuspendResumeEvents(t *testing.T) {
	ctx := WithRequest(context.Background(), Request{UserID: "idle_controller", AuthSessionID: "sess-1", AuthnMethod: AuthnSession})
	idle := System("idle_controller", "machine.suspend", OutcomeAccepted).Reason("idle").Target("p", "m").Operation("op").With("checkpoint_id", "c", "issuer_id", "u")
	got := idle.fill(ctx)
	if got.ActorKind != ActorSystem || got.ActorID != "idle_controller" || got.AuthnMethod != AuthnNone || got.AuthSessionID != "" {
		t.Fatal("system actor", got)
	}
	fp := make([]byte, 32)
	for name, e := range map[string]Event{
		"idle suspend":        idle,
		"max runtime suspend": idle.Reason("max_runtime"),
		"user suspend":        User("u", "machine.suspend", OutcomeAccepted).Target("p", "m").Operation("op").With("checkpoint_id", "c"),
		"user resume":         User("u", "machine.resume", OutcomeAccepted).Target("p", "m").Operation("op").With("checkpoint_id", "c", "retry", false),
		"wake":                User("u", "machine.resume", OutcomeAccepted).Reason("wake").Target("p", "m").Operation("op").With("checkpoint_id", "c", "retry", true),
		"suspend completion":  Node("n", fp, "machine.suspend", OutcomeSucceeded).Target("p", "m").Operation("op").With("receipt_sha256", "ab"),
		"resume completion":   Node("n", fp, "machine.resume", OutcomeSucceeded).Target("p", "m").Operation("op").With("receipt_sha256", "ab"),
		"cancel completion":   Node("n", fp, "publication.cancel", OutcomeSucceeded).Target("p", "x").Operation("op").With("receipt_sha256", "ab"),
	} {
		if _, err := validate(e.fill(ctx)); err != nil {
			t.Error(name, err)
		}
	}
	for name, e := range map[string]Event{
		"system stop":            System("idle_controller", "machine.stop", OutcomeAccepted).Target("p", "m").Operation("op"),
		"system resume":          System("idle_controller", "machine.resume", OutcomeAccepted).Target("p", "m").Operation("op"),
		"unknown reason":         idle.Reason("bored"),
		"wake reason on suspend": idle.Reason("wake"),
		"suspend succeeded":      User("u", "machine.suspend", OutcomeSucceeded).Target("p", "m").Operation("op"),
		"retry as text":          User("u", "machine.resume", OutcomeAccepted).Target("p", "m").Operation("op").With("retry", "false"),
		"free text detail":       User("u", "machine.resume", OutcomeAccepted).Target("p", "m").Operation("op").With("checkpoint_id", "a b"),
		"suspend node detail":    Node("n", fp, "machine.suspend", OutcomeSucceeded).Target("p", "m").Operation("op").With("checkpoint_id", "c"),
		"resume no operation":    Node("n", fp, "machine.resume", OutcomeSucceeded).Target("p", "m").With("receipt_sha256", "ab"),
		"cancel no operation":    Node("n", fp, "publication.cancel", OutcomeSucceeded).Target("p", "x").With("receipt_sha256", "ab"),
		"system no actor":        System("", "machine.suspend", OutcomeAccepted).Target("p", "m").Operation("op"),
	} {
		if _, err := validate(e.fill(ctx)); !errors.Is(err, ErrInvalidEvent) {
			t.Error(name, err)
		}
	}
}

// SEC-07 S4 publication retention and restore (design §1.4): the tombstone,
// its revoke and the collection reassignment settle in their transaction
// (succeeded), the restore is admitted (accepted). A reassignment's reason
// is one of the two source dispositions, and no node completes any of them.
func TestPublicationRetentionEvents(t *testing.T) {
	ctx := context.Background()
	fp := make([]byte, 32)
	tomb := User("u", "publication.tombstone", OutcomeSucceeded).Target("p", "x").Operation("op").With("grace_seconds", int64(3600), "publication_state", "canceled_dispatched")
	move := Admin("a", "publication.collection.reassign", OutcomeSucceeded).Reason("source_declared_lost").Target("p", "x").Operation("op").With("tombstone_operation_id", "t", "from_node_id", "n1", "to_node_id", "n2", "collection_started", true)
	for name, e := range map[string]Event{
		"tombstone":        tomb,
		"tombstone revoke": User("u", "publication.tombstone_revoke", OutcomeSucceeded).Target("p", "x").Operation("op").With("tombstone_operation_id", "t"),
		"reassign lost":    move,
		"reassign revoked": move.Reason("source_revoked"),
		"restore":          User("u", "publication.restore", OutcomeAccepted).Target("p", "x").Operation("op").With("machine_id", "m"),
	} {
		if _, err := validate(e.fill(ctx)); err != nil {
			t.Error(name, err)
		}
	}
	for name, e := range map[string]Event{
		"tombstone accepted":   User("u", "publication.tombstone", OutcomeAccepted).Target("p", "x").Operation("op"),
		"grace as text":        tomb.With("grace_seconds", "3600"),
		"tombstone machine":    tomb.With("machine_id", "m"),
		"revoke accepted":      User("u", "publication.tombstone_revoke", OutcomeAccepted).Target("p", "x").Operation("op"),
		"reassign no reason":   move.Reason("bored"),
		"reassign node reason": move.Reason("compromised"),
		"started as text":      move.With("collection_started", "true"),
		"restore succeeded":    User("u", "publication.restore", OutcomeSucceeded).Target("p", "x").Operation("op"),
		"restore snapshot":     User("u", "publication.restore", OutcomeAccepted).Target("p", "x").Operation("op").With("snapshot_id", "s"),
		"restore completion":   Node("n", fp, "publication.restore", OutcomeSucceeded).Target("p", "x").Operation("op").With("receipt_sha256", "ab"),
		"tombstone completion": Node("n", fp, "publication.tombstone", OutcomeSucceeded).Target("p", "x").Operation("op").With("receipt_sha256", "ab"),
		"system tombstone":     System("retention", "publication.tombstone", OutcomeSucceeded).Target("p", "x").Operation("op"),
	} {
		if _, err := validate(e.fill(ctx)); !errors.Is(err, ErrInvalidEvent) {
			t.Error(name, err)
		}
	}
	for _, action := range []string{"publication.tombstone", "publication.tombstone_revoke", "publication.collection.reassign", "publication.restore"} {
		if spec := Actions[action]; spec.TargetKind != "publication" || spec.Completion != nil {
			t.Error(action, spec)
		}
	}
}

// Unknown keys may carry raw input. Neither refusal errors nor the receipt
// filed with a reviewer may disclose the rejected input or the affected row.
func TestAuditRefusalAndReceiptRedaction(t *testing.T) {
	const private = "private-session-marker"
	for _, event := range []Event{validEvent().With(private, true), validEvent().With("previous_state", "free text "+private)} {
		if _, err := validate(event.fill(context.Background())); !errors.Is(err, ErrInvalidEvent) || strings.Contains(err.Error(), private) {
			t.Fatal("unredacted or missing refusal")
		}
	}
	row := goldenRow()
	row.ActorID = private
	row.AuthSessionID = private
	row.Details = []byte(`{"marker":"` + private + `"}`)
	row.PrevHash = make([]byte, 32)
	row.RowHash = Hash(row, row.PrevHash)
	for _, want := range []string{ResultPassUnanchoredTail, ResultFail} {
		v := NewVerifier(row.Seq)
		v.Add(row)
		receipt := v.Finish(row.Seq, row.RowHash)
		raw, err := json.Marshal(receipt)
		if err != nil || receipt.Result != want || bytes.Contains(raw, []byte(private)) {
			t.Fatal("unexpected or unredacted receipt", err)
		}
		row.ActorID = "changed"
	}
}

func TestVerifierOwnsAcceptedHash(t *testing.T) {
	t.Run("reader reuses buffer", func(t *testing.T) {
		rows := chain(2)
		v := NewVerifier(1)
		buf := make([]byte, 32)
		for _, row := range rows {
			copy(buf, row.RowHash)
			row.RowHash = buf
			v.Add(row)
		}
		clear(buf)
		if r := v.Finish(2, rows[1].RowHash); r.Result != ResultPassUnanchoredTail {
			t.Fatal(r)
		}
	})
	t.Run("changed predecessor", func(t *testing.T) {
		rows := chain(2)
		v := NewVerifier(1)
		v.Add(rows[0])
		// chain shares the first row's hash with the next row's link.
		rows[1].PrevHash[0] ^= 1
		rows[1].RowHash = Hash(rows[1], rows[1].PrevHash)
		v.Add(rows[1])
		if r := v.Finish(2, rows[1].RowHash); r.Failure == nil || r.Failure.Kind != KindChainBreak {
			t.Fatal(r)
		}
	})
	t.Run("tail changed before finish", func(t *testing.T) {
		row := chain(2)[1]
		v := NewVerifier(2)
		v.Add(row)
		row.RowHash[0] ^= 1
		if r := v.Finish(2, row.RowHash); r.Failure == nil || r.Failure.Kind != KindHeadMismatch {
			t.Fatal(r)
		}
	})
}
