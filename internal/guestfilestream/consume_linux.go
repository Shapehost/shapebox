//go:build linux

package guestfilestream

import (
	"context"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// ConsumeCommitted pins a committed upload's identity and copies its verified
// bytes into an immutable anonymous file before handing it to a trusted consumer.
// No caller-selected path is opened, and the transfer lock covers consumption.
func (e *Engine) ConsumeCommitted(ctx context.Context, c Command, d Descriptor, r Receipt, consume func(*os.File) error) error {
	if c.Action != ActionPut || c.Size <= 0 || !d.ValidFor(c) || !r.ValidFor(c) || r.State != "committed" || consume == nil {
		return ErrInvalid
	}
	dh, err := d.SHA256()
	if err != nil || r.DescriptorSHA256 != dh {
		return ErrInvalid
	}
	s, err := e.enter(ctx, c)
	if err != nil {
		return err
	}
	defer s.finish()
	st, hurt, err := s.inspect(never)
	if err != nil {
		return err
	}
	if hurt {
		return s.refuseDamaged()
	}
	if st.State != "committed" || st.Descriptor == nil || *st.Descriptor != d || st.Receipt == nil || *st.Receipt != r {
		return ErrUncertain
	}
	if err = s.checkEpoch(); err != nil {
		return err
	}
	record, err := s.read("commit.json")
	if err != nil || record.Identity == nil {
		return ErrUncertain
	}
	fd, err := openat(s.workspace, c.Name, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), "committed-upload")
	defer f.Close()
	identity, size, err := statFile(fd)
	if err != nil || identity != *record.Identity || size != d.Size {
		return ErrUncertain
	}
	immutableFD, err := unix.MemfdCreate("android-apk", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return err
	}
	immutable := os.NewFile(uintptr(immutableFD), "verified-upload")
	defer immutable.Close()
	size, sha, err := copyHashed(s.ctx, immutable, f, d.Size)
	if err != nil || size != d.Size || sha != d.ContentSHA256 {
		return ErrUncertain
	}
	if _, err = unix.FcntlInt(uintptr(immutableFD), unix.F_ADD_SEALS, unix.F_SEAL_WRITE|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK|unix.F_SEAL_SEAL); err != nil {
		return err
	}
	if _, err = immutable.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if err = s.checkEpoch(); err != nil {
		return err
	}
	if err = s.ctx.Err(); err != nil {
		return err
	}
	return consume(immutable)
}
