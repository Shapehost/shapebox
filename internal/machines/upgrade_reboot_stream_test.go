//go:build unix

package machines

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"
)

func rebootStreamFixture(t *testing.T) (RebootObservationScope, RebootObservation) {
	t.Helper()
	r := restartReceiptFixture(t)
	raw, digest := sealRestartReceipt(t, &r)
	s := RebootObservationScope{
		Node: strings.Repeat("a", 32), Schema: "sample", InstallSHA256: upgradeHistoryHash([]byte("install")),
		IssuerHeadSHA256: upgradeHistoryHash([]byte("head")), AuthorizationSHA256: upgradeHistoryHash([]byte("grant")),
		SourceGeneration: upgradeHistoryHash([]byte("old")), Certificate: [32]byte{1}, CertificateExpires: r.CompletedAt.Add(time.Hour),
	}
	id := strings.Repeat("b", 32)
	o := RebootObservation{
		At: r.CompletedAt.Add(time.Second), Heartbeat: r.StartedAt.Add(-time.Second), Sequence: 9, Epoch: 2,
		Generation: r.GenerationSHA256, Invocation: id, Challenge: r.OperationID, Digest: digest,
		Capabilities: []byte(`{"service_invocation_id": "` + id + `", "host_generation_sha256": "` + r.GenerationSHA256 + `"}`),
		Receipt:      bytes.ReplaceAll(raw, []byte(`":`), []byte(`": `)),
		Issued:       sql.NullTime{Time: r.StartedAt, Valid: true}, Expires: sql.NullTime{Time: r.StartedAt.Add(5 * time.Minute), Valid: true},
		Accepted: sql.NullTime{Time: r.CompletedAt, Valid: true}, ValidUntil: sql.NullTime{Time: r.CompletedAt.Add(15 * time.Minute), Valid: true},
	}
	if !s.Valid() || !o.streamValid(s) {
		t.Fatal("invalid observation fixture")
	}
	return s, o
}

func runRebootStream(ctx context.Context, c *net.UnixConn, auth string, live func() bool, read rebootReadFunc) <-chan error {
	done := make(chan error, 1)
	go func() {
		err := serveRebootObservation(ctx, c, auth, live, read)
		c.Close()
		done <- err
	}()
	return done
}

func TestRebootObservationStream(t *testing.T) {
	scope, accepted := rebootStreamFixture(t)
	pending := accepted
	pending.Accepted, pending.ValidUntil, pending.Receipt, pending.Digest = sql.NullTime{}, sql.NullTime{}, nil, ""
	client, server := coldStreamPair(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	checks, calls := 0, 0
	done := runRebootStream(ctx, server, scope.AuthorizationSHA256, func() bool { checks++; return true },
		func(step context.Context, got RebootObservationScope) (RebootObservation, error) {
			end, bounded := step.Deadline()
			if got != scope || !bounded || time.Until(end) > rebootReadWindow || checks != 2*calls+1 {
				return RebootObservation{}, ErrInvalid
			}
			calls++
			if calls < 100 {
				return pending, nil
			}
			value := accepted
			zone := time.FixedZone("db", 7200)
			value.At, value.Heartbeat = value.At.In(zone), value.Heartbeat.In(zone)
			value.Accepted.Time = value.Accepted.Time.In(zone)
			return value, nil
		})
	o, err := NewRebootObserver(client, scope)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 100; i++ {
		want := pending
		if i == 100 {
			want = accepted
		}
		if got, err := o.Read(ctx); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("read %d changed the observed evidence: %v", i, err)
		}
	}
	if client.CloseWrite() != nil || <-done != nil || calls != 100 || checks != 200 {
		t.Fatal("incomplete exchange or liveness check")
	}
}

func TestRebootObservationStreamRefusal(t *testing.T) {
	scope, obs := rebootStreamFixture(t)
	for _, name := range []string{"grant", "before", "after", "reader", "invalid"} {
		t.Run(name, func(t *testing.T) {
			client, server := coldStreamPair(t)
			auth := scope.AuthorizationSHA256
			if name == "grant" {
				auth = scope.InstallSHA256
			}
			checks, reads := 0, 0
			done := runRebootStream(t.Context(), server, auth, func() bool {
				checks++
				return !(name == "before" && checks == 1 || name == "after" && checks == 2)
			}, func(context.Context, RebootObservationScope) (RebootObservation, error) {
				reads++
				if name == "reader" {
					return obs, errors.New("private diagnosis")
				}
				if name == "invalid" {
					return RebootObservation{}, nil
				}
				return obs, nil
			})
			o, err := NewRebootObserver(client, scope)
			if err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if got, err := o.Read(t.Context()); !errors.Is(err, ErrConflict) || !reflect.DeepEqual(got, RebootObservation{}) {
					t.Fatal("partial result or observer reuse")
				}
			}
			if !errors.Is(<-done, ErrConflict) || (reads == 0) != (name == "grant" || name == "before") {
				t.Fatal("missing server refusal")
			}
		})
	}
}

func TestRebootObservationStreamRequest(t *testing.T) {
	scope, obs := rebootStreamFixture(t)
	for _, name := range []string{"scope", "number", "nonce", "expired", "idle-cancellation"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			client, server := coldStreamPair(t)
			calls := 0
			done := runRebootStream(ctx, server, scope.AuthorizationSHA256, func() bool { return true },
				func(context.Context, RebootObservationScope) (RebootObservation, error) { calls++; return obs, nil })
			q := rebootReadRequest{Number: 1, Nonce: [32]byte{1}, Until: time.Now().Add(2 * time.Second).UnixNano(), Scope: scope}
			var reply rebootReadReply
			if !writeRebootFrame(client, rebootRequestLimit, q) || !readRebootFrame(client, rebootReplyLimit, &reply) || reply.Request != q {
				t.Fatal("first observation failed")
			}
			q.Number++
			q.Nonce[0]++
			switch name {
			case "scope":
				q.Scope.Schema = "other"
			case "number":
				q.Number++
			case "nonce":
				q.Nonce = reply.Request.Nonce
			case "expired":
				q.Until = time.Now().UnixNano()
			case "idle-cancellation":
				cancel()
			}
			if name != "idle-cancellation" && !writeRebootFrame(client, rebootRequestLimit, q) {
				t.Fatal("request write")
			}
			select {
			case err := <-done:
				if !errors.Is(err, ErrConflict) || calls != 1 {
					t.Fatal("server continued a refused stream")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("server blocked after refusal")
			}
		})
	}
}

func TestRebootObservationStreamReply(t *testing.T) {
	scope, obs := rebootStreamFixture(t)
	for _, name := range []string{"nonce", "number", "truncated", "cancel", "concurrent"} {
		t.Run(name, func(t *testing.T) {
			client, server := coldStreamPair(t)
			o, err := NewRebootObserver(client, scope)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan bool, 1)
			go func() {
				got, err := o.Read(ctx)
				done <- errors.Is(err, ErrConflict) && reflect.DeepEqual(got, RebootObservation{})
			}()
			var q rebootReadRequest
			if !readRebootFrame(server, rebootRequestLimit, &q) || q.Nonce == [32]byte{} {
				t.Fatal("missing request")
			}
			switch name {
			case "cancel":
				cancel()
			case "concurrent":
				if _, err := o.Read(ctx); err == nil {
					t.Fatal("accepted simultaneous read")
				}
			case "truncated":
				server.Write([]byte{0, 0, 0, 5, '{'})
				server.CloseWrite()
			default:
				if name == "nonce" {
					q.Nonce[0] ^= 1
				} else {
					q.Number++
				}
				if !writeRebootFrame(server, rebootReplyLimit, rebootReadReply{q, obs}) {
					t.Fatal("reply write")
				}
			}
			select {
			case ok := <-done:
				if !ok {
					t.Fatal("invalid reply accepted")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("client remained blocked")
			}
			if _, err := o.Read(t.Context()); err == nil {
				t.Fatal("observer reused after failure")
			}
		})
	}
}

func TestRebootObservationStreamFraming(t *testing.T) {
	var b bytes.Buffer
	if !writeRebootFrame(&b, rebootRequestLimit, rebootReadRequest{Number: 1}) {
		t.Fatal("fixture encoding")
	}
	body := b.Bytes()[4:]
	for _, raw := range [][]byte{
		nil, make([]byte, rebootRequestLimit+1), append([]byte(" "), body...),
		append([]byte(`{"Number":1,`), body[1:]...), append([]byte(`{"extra":1,`), body[1:]...),
	} {
		frame := append(binary.BigEndian.AppendUint32(nil, uint32(len(raw))), raw...)
		var got rebootReadRequest
		if readRebootFrame(bytes.NewReader(frame), rebootRequestLimit, &got) {
			t.Fatal("accepted invalid framing")
		}
	}
}
