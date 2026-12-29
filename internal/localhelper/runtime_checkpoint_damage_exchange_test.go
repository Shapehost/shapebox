package localhelper

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

func TestDamageExchange(t *testing.T) {
	signer := sec15Signer(t)
	in := helperDamageStopRequest(t, signer)
	r := in.Startup
	cmd := r.Command
	id := cmd.Candidate.Identity
	node := in.Grant.Payload.NodeID
	hash := cmd.SHA256()
	for _, phases := range [][]string{nil, {"boot"}, {"prepare", "boot"}} {
		t.Run("result_"+strings.Join(phases, "_"), func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			client := damageExchange{conn: a, reader: a, cmd: cmd}
			server := damageExchange{conn: b, reader: b, cmd: cmd}
			done := make(chan error, 1)
			go func() {
				calls := 0
				got, err := client.respond(ctx, func(ctx context.Context, op, digest, challenge string) (executiongrant.Grant, error) {
					calls++
					now := time.Now().UTC()
					return signer.SignDamageRecovery(digest, node, id.NodeGenerationSHA256, op, challenge, now, now.Add(20*time.Second))
				})
				if err == nil && (calls != len(phases) || got.SHA256() != r.SHA256()) {
					err = executiongrant.ErrInvalid
				}
				done <- err
			}()
			for _, phase := range phases {
				_, err := server.challenge(ctx, phase, id.OperationID, hash, func(g executiongrant.Grant) error {
					return cmd.VerifyGrant(signer.PublicKey(), node, id.NodeGenerationSHA256, g, time.Now())
				})
				if err != nil {
					t.Fatal(err)
				}
			}
			result := damageFrame{Version: 1, Phase: "result", Operation: id.OperationID, Digest: hash, Result: &r}
			if err := result.write(b); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestDamageExchangeRefusals(t *testing.T) {
	in := helperDamageStopRequest(t, sec15Signer(t))
	cmd := in.Startup.Command
	base := damageFrame{Version: 1, Phase: "prepare", Challenge: "prepare:" + strings.Repeat("c", 32), Operation: cmd.Candidate.Identity.OperationID, Digest: cmd.SHA256()}
	for _, kind := range []string{"operation", "digest", "phase", "grant", "result", "duplicate", "reverse", "second_boot", "incomplete", "changed", "version"} {
		t.Run(kind, func(t *testing.T) {
			x := damageExchange{cmd: cmd}
			f := base
			switch kind {
			case "operation":
				f.Operation = strings.Repeat("0", 32)
			case "digest":
				f.Digest = strings.Repeat("0", 64)
			case "phase":
				f.Phase = "other"
			case "version":
				f.Version++
			case "grant":
				f.Grant = &in.Grant
			case "result":
				f.Result = &in.Startup
			case "duplicate":
				x.accept(base)
			case "reverse", "second_boot":
				boot := base
				boot.Phase = "boot"
				boot.Challenge = "boot:" + strings.Repeat("b", 32)
				x.accept(boot)
				if kind == "second_boot" {
					f = boot
				}
			case "incomplete", "changed":
				f.Phase = "result"
				f.Challenge = ""
				r := in.Startup
				if kind == "incomplete" {
					x.accept(base)
				} else {
					r.ProcessStateLost = false
				}
				f.Result = &r
			}
			if x.accept(f) {
				t.Fatal("unexpected acceptance")
			}
		})
	}
	for _, raw := range []string{"", `{"version":1,"version":1}`, `{"unknown":true}`, strings.Repeat("x", 4097), `{}` + "\n"} {
		var b bytes.Buffer
		binary.Write(&b, binary.BigEndian, uint32(len(raw)))
		b.WriteString(raw)
		if _, err := readDamageFrame(&b, 4096); err == nil {
			t.Fatal("accepted malformed frame")
		}
	}
}

func TestDamageExchangeInterrupted(t *testing.T) {
	in := helperDamageStopRequest(t, sec15Signer(t))
	cmd := in.Startup.Command
	for _, kind := range []string{"cancel", "truncated", "wrong_phase", "untrusted"} {
		t.Run(kind, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			x := damageExchange{conn: a, reader: a, cmd: cmd}
			go func() {
				defer b.Close()
				f, err := readDamageFrame(b, 4096)
				if err != nil {
					return
				}
				switch kind {
				case "cancel":
					cancel()
					<-ctx.Done()
					return
				case "truncated":
					b.Write([]byte{0, 0, 0, 4, 1})
					return
				case "wrong_phase":
					f.Phase = "boot"
				}
				g := in.Grant
				g.Payload.DamageChallenge = f.Challenge
				f.Grant = &g
				f.write(b)
			}()
			verified := false
			_, err := x.challenge(ctx, "prepare", cmd.Candidate.Identity.OperationID, cmd.SHA256(), func(g executiongrant.Grant) error {
				verified = true
				return executiongrant.ErrInvalid
			})
			if err == nil || verified != (kind == "untrusted") {
				t.Fatal(err, verified)
			}
		})
	}
}

func TestDamageExchangePreparationReplay(t *testing.T) {
	signer := sec15Signer(t)
	in := helperDamageStopRequest(t, signer)
	cmd := in.Startup.Command
	id := cmd.Candidate.Identity
	node := in.Grant.Payload.NodeID
	hash := cmd.SHA256()
	var grant executiongrant.Grant
	for _, phase := range []string{"prepare", "boot", "prepare"} {
		a, b := net.Pipe()
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		server := damageExchange{conn: b, reader: b, cmd: cmd}
		fresh := grant.Signature == ""
		done := make(chan error, 1)
		go func() {
			defer a.Close()
			f, err := readDamageFrame(a, 4096)
			if err == nil && fresh {
				now := time.Now().UTC()
				grant, err = signer.SignDamageRecovery(hash, node, id.NodeGenerationSHA256, id.OperationID, f.Challenge, now, now.Add(20*time.Second))
			}
			if err == nil {
				f.Grant = &grant
				err = f.write(a)
			}
			done <- err
		}()
		_, err := server.challenge(ctx, phase, id.OperationID, hash, func(g executiongrant.Grant) error {
			return cmd.VerifyGrant(signer.PublicKey(), node, id.NodeGenerationSHA256, g, time.Now())
		})
		cancel()
		b.Close()
		if e := <-done; e != nil {
			t.Fatal(e)
		}
		if (err == nil) != fresh {
			t.Fatal(phase, err)
		}
	}
}

func TestDamageExchangeStalledWrite(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	a.SetDeadline(time.Now().Add(3 * time.Second))
	client := damageExchange{conn: a}
	err := client.reply(ctx, damageFrame{}, func(context.Context, string, string, string) (executiongrant.Grant, error) {
		return executiongrant.Grant{}, nil
	})
	if err == nil || ctx.Err() == nil {
		t.Fatal("write did not fail on cancellation")
	}
	b.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := b.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal("stalled connection still open", err)
	}
}

func TestDamageExchangeRejectsBeforeSigning(t *testing.T) {
	cmd := helperDamageStopRequest(t, sec15Signer(t)).Startup.Command
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	var buffered bytes.Buffer
	f := damageFrame{Version: 1, Phase: "boot", Operation: cmd.Candidate.Identity.OperationID, Digest: strings.Repeat("0", 64)}
	if err := f.write(&buffered); err != nil {
		t.Fatal(err)
	}
	client := damageExchange{conn: a, reader: &buffered, cmd: cmd}
	_, err := client.respond(context.Background(), func(context.Context, string, string, string) (executiongrant.Grant, error) {
		t.Fatal("substituted command reached signer")
		return executiongrant.Grant{}, nil
	})
	if err == nil {
		t.Fatal("accepted substituted command")
	}
}
