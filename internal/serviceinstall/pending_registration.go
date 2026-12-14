//go:build linux || darwin

package serviceinstall

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"syscall"
	"time"

	"github.com/shapehost/shapebox/internal/nodeclient"
)

// pendingRegistration is local approval, provisioned independently of the
// sender. The offline release review and the split service plan have distinct
// digests. Both must be approved for this attempt before opening the channel.
// This adapter has no live caller. Apply still uses its existing source.
type pendingRegistration struct {
	review, plan, node, id string
	issued, expires        int64
}

func (a pendingRegistration) active() bool {
	now := time.Now().Unix()
	return a.issued > 0 && a.issued <= now && now < a.expires &&
		a.expires-a.issued >= 60 && a.expires-a.issued <= 3600
}

// authenticate matches release_n_ticket_pending.seal. The tag covers the
// exact 88-byte header and the canonical 43-byte representation together.
func (a pendingRegistration) authenticate(ticket, frame, key []byte) bool {
	if len(ticket) != 43 || len(frame) != 120 || len(key) != 32 || !a.active() {
		return false
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(frame[:88])
	mac.Write(ticket)
	tag := mac.Sum(nil)
	defer clear(tag)
	if !hmac.Equal(tag, frame[88:]) || string(frame[:8]) != "SBX-PND1" ||
		hex.EncodeToString(frame[8:40]) != a.review ||
		hex.EncodeToString(frame[40:56]) != a.node ||
		hex.EncodeToString(frame[56:72]) != a.id ||
		binary.BigEndian.Uint64(frame[72:80]) != uint64(a.issued) ||
		binary.BigEndian.Uint64(frame[80:88]) != uint64(a.expires) {
		return false
	}
	var raw [32]byte
	defer clear(raw[:])
	n, err := base64.RawURLEncoding.Strict().Decode(raw[:], ticket)
	return err == nil && n == len(raw)
}

const registrationIntent = "registration.intent"

// A pinned root alone can refer to an old, renamed directory. Check its
// provisioned name too, including after the credential writer returns.
func registrationDirectory(journal *os.Root, dir *os.File) bool {
	info, err := dir.Stat()
	if err != nil || info.Mode() != os.ModeDir|0700 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	named, err := os.Lstat(journal.Name())
	return ok && st.Uid == uint32(os.Geteuid()) && err == nil && os.SameFile(info, named)
}

func registrationClaimIntact(journal *os.Root, claim *os.File, line string) bool {
	dir, err := journal.Open(".")
	if err != nil {
		return false
	}
	defer dir.Close()
	if !registrationDirectory(journal, dir) {
		return false
	}
	names, err := dir.Readdirnames(2)
	if err != nil || len(names) != 1 || names[0] != registrationIntent {
		return false
	}
	info, err := claim.Stat()
	if err != nil || info.Mode() != 0600 || info.Size() != int64(len(line)) {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	named, err := journal.Lstat(registrationIntent)
	if !ok || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || err != nil || !os.SameFile(info, named) {
		return false
	}
	buf := make([]byte, len(line))
	_, err = claim.ReadAt(buf, 0)
	return err == nil && string(buf) == line
}

// claimRegistration persists a one-way replay fence before the writer can see a ticket.
// Hold its inode open through the writer, including the final identity check.
func claimRegistration(journal *os.Root, line string) (*os.File, error) {
	dir, err := journal.Open(".")
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	defer dir.Close()
	if !registrationDirectory(journal, dir) {
		return nil, ErrRecoveryRequired
	}
	// This journal is separate from Apply's exact two-record receipt.
	if _, err := dir.Readdirnames(1); err != io.EOF {
		return nil, ErrRecoveryRequired
	}
	f, err := journal.OpenFile(registrationIntent, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	if n, err := f.WriteString(line); err != nil || n != len(line) || f.Sync() != nil {
		f.Close()
		return nil, ErrRecoveryRequired
	}
	// Pin the same file for readback before closing the writer. A delayed
	// close error must stop handoff before the credential is exposed.
	created, statErr := f.Stat()
	pin, openErr := journal.OpenFile(registrationIntent, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	closeErr := f.Close()
	if openErr != nil {
		return nil, ErrRecoveryRequired
	}
	pinned, err := pin.Stat()
	if statErr != nil || closeErr != nil || err != nil || !os.SameFile(created, pinned) || dir.Sync() != nil || !registrationClaimIntact(journal, pin, line) {
		pin.Close()
		return nil, ErrRecoveryRequired
	}
	return pin, nil
}

// consume borrows the caller's pinned, exclusive, persistent installation
// journal. It takes ownership of all three private buffers. The writer must
// consume the input synchronously inside the authenticated staging scope.
func (a pendingRegistration) consume(ctx context.Context, p Plan, config, ticket, frame, key []byte, journal *os.Root, write func(inputFile) error) error {
	defer clear(ticket)
	defer clear(frame)
	defer clear(key)
	var nc nodeclient.Config
	if journal == nil || write == nil || p.Digest != a.plan || ValidatePlan(p) != nil ||
		len(config) > maxJSON || hash(config) != p.NodeConfig.SHA256 ||
		decode(config, &nc) != nil || nc.Validate() != nil ||
		nc.ExpectedNodeID != a.node || nc.TicketFile != "/etc/shapebox-input/ticket" ||
		nc.NodeCAFile != p.NodeCA.Path || nc.ServerCAFile != p.ServerCA.Path ||
		!a.authenticate(ticket, frame, key) ||
		nc.AutoQualification != p.AutomaticQualification ||
		validatePublicationNode(p, nc) != nil || validateRuntimeNode(p, nc) != nil ||
		validateRuntimeTrustNode(p, nc) != nil {
		return ErrRecoveryRequired
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	line := "v1 " + a.id + " claimed\n"
	pin, err := claimRegistration(journal, line)
	if err != nil {
		return err
	}
	defer pin.Close()
	if ctx.Err() != nil || !a.active() || write(enrollmentTicketInput(ticket)) != nil ||
		!registrationClaimIntact(journal, pin, line) || ctx.Err() != nil || !a.active() {
		return ErrRecoveryRequired
	}
	return nil
}
