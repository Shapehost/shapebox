package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"

	"github.com/shapehost/shapebox/internal/guestfilestream"
	"golang.org/x/sys/unix"
)

// A stable opened descriptor is retained through hashing and upload. Path
// replacement cannot substitute a different file; SendPayload checks bytes again.
func openStreamUpload(ctx context.Context, path string) (*os.File, int64, string, error) {
	dir, name, err := fileParent(path)
	if err != nil {
		return nil, 0, "", err
	}
	defer unix.Close(dir)
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, 0, "", errors.New("cannot open regular upload")
	}
	f := os.NewFile(uintptr(fd), name)
	fail := func(err error) (*os.File, int64, string, error) { f.Close(); return nil, 0, "", err }
	before, err := f.Stat()
	if err != nil || !before.Mode().IsRegular() || before.Size() < 0 || before.Size() > guestfilestream.MaxFileBytes {
		return fail(errors.New("upload must be regular and at most 64 MiB"))
	}
	h := sha256.New()
	buf := make([]byte, guestfilestream.MaxChunkBytes)
	var total int64
	for {
		if err = ctx.Err(); err != nil {
			return fail(err)
		}
		n, e := f.Read(buf)
		total += int64(n)
		if total > guestfilestream.MaxFileBytes {
			return fail(errors.New("upload grew beyond limit"))
		}
		h.Write(buf[:n])
		if e == io.EOF {
			break
		}
		if e != nil {
			return fail(e)
		}
	}
	after, err := f.Stat()
	if err != nil || after.Size() != before.Size() || total != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		return fail(errors.New("upload changed while hashing"))
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return fail(err)
	}
	return f, total, hex.EncodeToString(h.Sum(nil)), nil
}

type streamDownload struct {
	dir        int
	name, temp string
	file       *os.File
	identity   unix.Stat_t
	linked     bool
}

func newStreamDownload(path string) (*streamDownload, error) {
	dir, name, err := fileParent(path)
	if err != nil {
		return nil, err
	}
	var existing unix.Stat_t
	if e := unix.Fstatat(dir, name, &existing, unix.AT_SYMLINK_NOFOLLOW); e == nil {
		unix.Close(dir)
		return nil, errors.New("output must not exist")
	} else if !errors.Is(e, unix.ENOENT) {
		unix.Close(dir)
		return nil, errors.New("cannot inspect output path")
	}
	var random [16]byte
	if _, err = rand.Read(random[:]); err != nil {
		unix.Close(dir)
		return nil, err
	}
	temp := ".agents-cloud-download-" + hex.EncodeToString(random[:])
	fd, err := unix.Openat(dir, temp, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		unix.Close(dir)
		return nil, err
	}
	d := &streamDownload{dir: dir, name: name, temp: temp, file: os.NewFile(uintptr(fd), temp)}
	if err = unix.Fstat(fd, &d.identity); err != nil {
		d.close()
		return nil, err
	}
	return d, nil
}
func (d *streamDownload) owned() bool {
	var st unix.Stat_t
	expectedLinks := uint64(1)
	if d.linked {
		expectedLinks = 2
	}
	return unix.Fstatat(d.dir, d.temp, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Dev == d.identity.Dev && st.Ino == d.identity.Ino && st.Mode&unix.S_IFMT == unix.S_IFREG && st.Uid == d.identity.Uid && st.Mode&0777 == 0600 && uint64(st.Nlink) == expectedLinks
}

func (d *streamDownload) publish() error {
	if !d.owned() {
		return errors.New("download staging identity changed")
	}
	if err := d.file.Sync(); err != nil {
		return err
	}
	// Same-directory hard link is atomic and refuses any existing destination.
	if err := unix.Linkat(d.dir, d.temp, d.dir, d.name, 0); err != nil {
		return errors.New("cannot publish download; output must not exist")
	}
	d.linked = true
	if err := unix.Fsync(d.dir); err != nil {
		return errors.New("download linked but directory sync failed; inspect output")
	}
	return nil
}
func (d *streamDownload) close() error {
	var err error
	if d.file != nil {
		err = d.file.Close()
		d.file = nil
	}
	if d.owned() {
		if e := unix.Unlinkat(d.dir, d.temp, 0); err == nil {
			err = e
		}
		if e := unix.Fsync(d.dir); err == nil {
			err = e
		}
	} else if d.identity.Ino != 0 {
		err = errors.New("download staging identity changed; retained unknown path")
	}
	if e := unix.Close(d.dir); err == nil {
		err = e
	}
	return err
}
