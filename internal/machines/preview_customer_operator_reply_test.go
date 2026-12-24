//go:build unix

package machines

import (
	"context"
	"crypto/ed25519"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCustomerOperatorResponder(t *testing.T) {
	dir, err := os.MkdirTemp("", "op-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "s")
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	project := strings.Repeat("a", 32)
	a := customerPreviewAssignment{Installation: [32]byte{1}, Revision: [32]byte{2}, Project: project, Generation: 4,
		Dashboard: "https://example.com", Origin: "https://apps.example.org", Registration: "example.org", Expires: time.Now().Add(time.Hour)}
	b := customerReservation{BindingID: strings.Repeat("b", 32), Generation: a.Generation}
	receipt, nonce := [32]byte{3}, [32]byte{4}
	want := customerApproval{Installation: a.Installation, Assignment: a.commitment(b.BindingID), Receipt: receipt,
		Project: project, BindingID: b.BindingID, Generation: a.Generation, InvalidThrough: 3}
	for _, name := range []string{"valid", "short", "wrong domain", "extra", "zero nonce", "missing EOF",
		"expired proof", "beyond assignment", "changed site", "wrong project", "wrong binding", "wrong receipt",
		"wrong assignment", "wrong installation", "old floor", "wrong signature", "wrong nonce", "signer error",
		"withdraw during", "replace during", "cancel during"} {
		t.Run(name, func(t *testing.T) {
			l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			set := customerAuthoritySet{project: project, installation: a.Installation, binding: b, origin: a.Origin, assignment: a}
			expires := a.Expires.Unix() - 1
			query := append([]byte("shapebox/customer-preview-query/v1\x00"), nonce[:]...)
			noFetch := true
			switch name {
			case "short":
				query = query[:len(query)-1]
			case "wrong domain":
				query[0] ^= 1
			case "extra":
				query = append(query, 0)
			case "zero nonce":
				clear(query[len(query)-32:])
			case "missing EOF":
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(ctx, 200*time.Millisecond)
				defer stop()
			case "expired proof":
				expires = time.Now().Unix()
			case "beyond assignment":
				expires = a.Expires.Unix() + 1
			case "changed site":
				set.origin = "https://other.example.org"
			default:
				noFetch = false
			}
			var source customerReviewSource
			review := source.publish(set)
			calls := 0
			authority := customerAuthority{Key: [32]byte(pub), MinimumInvalidThrough: 2}
			authority.Fetch = func(check context.Context, challenge [32]byte) (customerApproval, []byte, error) {
				calls++
				if deadline, ok := check.Deadline(); !ok || time.Until(deadline) > 2*time.Second || challenge != nonce {
					t.Error("unbounded or changed approval challenge")
				}
				d := want
				switch name {
				case "wrong project":
					d.Project = b.BindingID
				case "wrong binding":
					d.BindingID = project
				case "wrong receipt":
					d.Receipt[1]++
				case "wrong assignment":
					d.Assignment[1]++
				case "wrong installation":
					d.Installation[1]++
				case "old floor":
					d.InvalidThrough = 1
				case "wrong nonce":
					challenge[0]++
				case "withdraw during":
					source.withdraw()
				case "replace during":
					source.publish(set)
				case "cancel during":
					cancel()
				}
				msg, err := d.message(challenge)
				if err != nil {
					t.Error(err)
					return customerApproval{}, nil, err
				}
				sig := ed25519.Sign(key, msg)
				if name == "wrong signature" {
					sig[0] ^= 1
				}
				if name == "signer error" {
					return d, sig, ErrConflict
				}
				return d, sig, nil
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				conn, err := l.AcceptUnix()
				if err != nil {
					t.Error(err)
					return
				}
				review.respondCustomerQuery(ctx, conn, authority, receipt, expires, nil)
			}()
			defer func() {
				l.Close()
				<-done
				if noFetch && calls != 0 || !noFetch && calls != 1 {
					t.Errorf("unexpected approval calls: %d", calls)
				}
			}()
			if name == "valid" {
				op := CustomerPreviewOperator{Socket: path, Key: authority.Key, MinimumInvalidThrough: authority.MinimumInvalidThrough}
				got, sig, err := op.fetch(ctx, nonce)
				msg, _ := want.message(nonce)
				if err != nil || got != want || !ed25519.Verify(pub, msg, sig) {
					t.Fatal("client did not receive expected approval", err)
				}
				return
			}
			conn, err := net.DialUnix("unix", nil, l.Addr().(*net.UnixAddr))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			// A refused review can close the socket before the first write.
			_, writeErr := conn.Write(query)
			if name != "missing EOF" {
				conn.CloseWrite()
			}
			raw, err := io.ReadAll(conn)
			if len(raw) != 0 || !noFetch && writeErr != nil {
				t.Fatal("unexpected reply or failed query", writeErr)
			}
			if e, ok := err.(net.Error); ok && e.Timeout() {
				t.Fatal("operator did not close the socket")
			}
		})
	}
}
