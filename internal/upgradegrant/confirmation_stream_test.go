package upgradegrant

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"
)

func TestConfirmationStream(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	roots, serverCert, clientCert, _ := streamTestCertificates(t, now)
	for _, name := range []string{
		"success", "wire", "wrong_challenge", "wrong_digest", "short_reply", "long_reply", "malformed_nanos", "future", "early", "zero_invocation",
		"wrong_reader", "wrong_operator", "installer_protocol", "custody_protocol", "observation_protocol", "ready_protocol",
		"enrolled_reader", "enrolled_operator", "expired", "future_intent", "different_sequence", "different_generation", "different_plan",
		"invalid_invocation", "load_mismatch", "load_future", "load_error", "load_canceled",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			serverPin := sha256.Sum256(serverCert.Certificate[0])
			clientPin := sha256.Sum256(clientCert.Certificate[0])
			protocol := ConfirmationALPN
			_, reviewed := coordinationFixtures()
			reviewed.Intent, reviewed.RollbackIntent, reviewed.Expires = now.Add(-2*time.Minute), now.Add(-time.Minute), now.Add(time.Hour)
			switch name {
			case "wrong_reader":
				clientPin[0] ^= 1
			case "wrong_operator":
				serverPin[0] ^= 1
			case "installer_protocol":
				protocol = OperatorALPN
			case "custody_protocol":
				protocol = CustodyALPN
			case "observation_protocol":
				protocol = ObservationALPN
			case "ready_protocol":
				protocol = ObservationReadyALPN
			case "enrolled_reader":
				reviewed.Certificate = clientPin
			case "enrolled_operator":
				reviewed.Certificate = serverPin
			case "expired":
				reviewed.Expires = now.Add(-time.Second)
			case "future_intent":
				reviewed.RollbackIntent = now.Add(time.Minute)
			}
			remote := reviewed
			switch name {
			case "different_sequence":
				remote.Sequence++
			case "different_generation":
				remote.Generation = strings.Repeat("e", 64)
			case "different_plan":
				remote.Binding.PlanSHA256 = strings.Repeat("f", 64)
			}
			if !reviewed.Valid() || !remote.Valid() {
				t.Fatal("invalid confirmation fixture")
			}
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			reader, operator := &observationPipe{Conn: a}, &observationPipe{Conn: b}
			client := tls.Client(reader, &tls.Config{
				Certificates: []tls.Certificate{clientCert}, RootCAs: roots, ServerName: "installer.test",
				NextProtos: []string{protocol}, SessionTicketsDisabled: true, MinVersion: tls.VersionTLS13,
			})
			server := tls.Server(operator, &tls.Config{
				Certificates: []tls.Certificate{serverCert}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert,
				NextProtos: []string{protocol}, SessionTicketsDisabled: true, MinVersion: tls.VersionTLS13,
			})
			want := RollbackHeartbeatConfirmation{
				Registration: reviewed, Invocation: strings.Repeat("d", 32),
				AcceptedAt: now.Add(-10*time.Second + 123456789*time.Nanosecond),
			}
			calls := 0
			load := func(step context.Context) (RollbackHeartbeatConfirmation, error) {
				calls++
				until, _ := ctx.Deadline()
				if end, ok := step.Deadline(); !ok || end.After(until) || step.Err() != nil {
					t.Error("confirmation load outside the request window")
				}
				c := want
				switch name {
				case "invalid_invocation":
					c.Invocation = strings.Repeat("0", 32)
				case "load_mismatch":
					c.Registration.Sequence++
				case "load_future":
					c.AcceptedAt = now.Add(time.Minute)
				case "load_error":
					return c, errOperatorStream
				case "load_canceled":
					cancel()
				}
				return c, nil
			}
			// Construct the reply independently. A peer can authenticate and
			// still echo the wrong request or send an invalid timestamp.
			wire := func() error {
				s, err := openPinnedSession(ctx, server, clientPin, ConfirmationALPN)
				if err != nil {
					return err
				}
				defer s.Close()
				raw, err := json.Marshal(remote)
				if err != nil {
					return err
				}
				digest := sha256.Sum256(raw)
				req, err := s.Read(ctx)
				if err != nil || len(req) != 64 || !bytes.Equal(req[:32], digest[:]) || bytes.Equal(req[32:], make([]byte, 32)) {
					return errOperatorStream
				}
				reply := make([]byte, 108)
				copy(reply, req)
				copy(reply[64:96], want.Invocation)
				binary.BigEndian.PutUint64(reply[96:104], uint64(want.AcceptedAt.Unix()))
				binary.BigEndian.PutUint32(reply[104:], uint32(want.AcceptedAt.Nanosecond()))
				switch name {
				case "wrong_challenge":
					reply[63] ^= 1
				case "wrong_digest":
					reply[0] ^= 1
				case "short_reply":
					reply = reply[:107]
				case "long_reply":
					reply = append(reply, 0)
				case "malformed_nanos":
					// Normalizing this into the next second would still be in scope.
					binary.BigEndian.PutUint32(reply[104:], 1_000_000_000)
				case "future":
					binary.BigEndian.PutUint64(reply[96:104], uint64(now.Add(time.Minute).Unix()))
				case "early":
					binary.BigEndian.PutUint64(reply[96:104], uint64(remote.RollbackIntent.Unix()-1))
				case "zero_invocation":
					copy(reply[64:96], strings.Repeat("0", 32))
				}
				return s.Write(ctx, reply)
			}
			direct := false
			switch name {
			case "wire", "wrong_challenge", "wrong_digest", "short_reply", "long_reply", "malformed_nanos", "future", "early", "zero_invocation":
				direct = true
			}
			done := make(chan error, 1)
			go func() {
				if direct {
					done <- wire()
				} else {
					done <- ServeConfirmation(ctx, server, clientPin, remote, load)
				}
			}()
			got, err := ReadConfirmation(ctx, client, serverPin, reviewed)
			serveErr := <-done
			if ctx.Err() == context.DeadlineExceeded || !reader.closed.Load() || !operator.closed.Load() {
				t.Fatal("exchange timed out or leaked a connection")
			}
			wantCalls := 0
			switch name {
			case "success", "invalid_invocation", "load_mismatch", "load_future", "load_error", "load_canceled":
				wantCalls = 1
			}
			if calls != wantCalls || (serveErr == nil) != (direct || name == "success") {
				t.Fatal("unexpected confirmation load or serving result", calls, serveErr)
			}
			if name == "success" || name == "wire" {
				if err != nil || got != want {
					t.Fatal("missing or changed confirmation", err)
				}
			} else if err == nil || got != (RollbackHeartbeatConfirmation{}) {
				t.Fatal("released unverified confirmation")
			}
		})
	}
}
