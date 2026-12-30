//go:build linux

package androidorientation

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const Root = "/run/agents-cloud-android-display"

type state struct {
	Snapshot
	Owner string `json:"owner"`
}
type Store struct {
	root string
	uid  uint32
}

func System() Store { return Store{Root, 0} }
func (s Store) guard() error {
	if e := os.Mkdir(s.root, 0700); e != nil && !os.IsExist(e) {
		return ErrInvalid
	}
	for p := s.root; p != "/"; p = filepath.Dir(p) {
		st, e := os.Lstat(p)
		if e != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			return ErrInvalid
		}
	}
	st, e := os.Stat(s.root)
	if e != nil || st.Sys().(*syscall.Stat_t).Uid != s.uid || st.Mode().Perm() != 0700 {
		return ErrInvalid
	}
	return nil
}
func (s Store) lock(ctx context.Context, exclusive bool) (func(), error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if s.guard() != nil {
		return nil, ErrInvalid
	}
	f, e := os.OpenFile(s.root+"/lock", os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, ErrInvalid
	}
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Sys().(*syscall.Stat_t).Uid != s.uid || st.Sys().(*syscall.Stat_t).Nlink != 1 {
		f.Close()
		return nil, ErrInvalid
	}
	op := syscall.LOCK_SH
	if exclusive {
		op = syscall.LOCK_EX
	}
	for {
		if ctx.Err() != nil {
			f.Close()
			return nil, ctx.Err()
		}
		if e = syscall.Flock(int(f.Fd()), op|syscall.LOCK_NB); e == nil {
			return func() { f.Close() }, nil
		}
		if e != syscall.EWOULDBLOCK {
			f.Close()
			return nil, ErrInvalid
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}
func (s Store) read() (state, error) {
	var value state
	f, e := os.OpenFile(s.root+"/state.json", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return value, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() > 2048 || st.Sys().(*syscall.Stat_t).Uid != s.uid || st.Sys().(*syscall.Stat_t).Nlink != 1 {
		return value, ErrInvalid
	}
	decoder := json.NewDecoder(io.LimitReader(f, 2049))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&value) != nil || decoder.Decode(&struct{}{}) != io.EOF || !value.Valid() || !digest.MatchString(value.Owner) {
		return value, ErrInvalid
	}
	return value, nil
}
func nonce() (string, error) {
	var raw [16]byte
	if _, e := rand.Read(raw[:]); e != nil {
		return "", e
	}
	return hex.EncodeToString(raw[:]), nil
}
func (s Store) write(value state) error {
	if !value.Valid() || !digest.MatchString(value.Owner) {
		return ErrInvalid
	}
	id, e := nonce()
	if e != nil {
		return e
	}
	path := s.root + "/.next-" + id
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return e
	}
	defer os.Remove(path)
	raw, _ := json.Marshal(value)
	_, e = f.Write(raw)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil || ce != nil {
		return ErrInvalid
	}
	if os.Rename(path, s.root+"/state.json") != nil {
		return ErrInvalid
	}
	dir, e := os.Open(s.root)
	if e != nil {
		return e
	}
	defer dir.Close()
	return dir.Sync()
}
func (s Store) Init(ctx context.Context, owner string, width, height int) (Snapshot, error) {
	unlock, e := s.lock(ctx, true)
	if e != nil {
		return Snapshot{}, e
	}
	defer unlock()
	old, e := s.read()
	if e == nil && old.Owner == owner {
		return old.Snapshot, nil
	}
	if e != nil && !os.IsNotExist(e) {
		return Snapshot{}, ErrInvalid
	}
	orientation := "portrait"
	if width == 1280 && height == 720 {
		orientation = "landscape"
	} else if width != 720 || height != 1280 {
		return Snapshot{}, ErrInvalid
	}
	id, e := nonce()
	if e != nil {
		return Snapshot{}, e
	}
	value := state{Snapshot: Snapshot{id, orientation, width, height, true}, Owner: owner}
	if e = s.write(value); e != nil {
		return Snapshot{}, e
	}
	return value.Snapshot, nil
}

// Current reads one atomic state file without waiting behind a rotation, so old
// connections can be canceled while the rotation holds its exclusive lease.
func (s Store) Current(owner string) (Snapshot, error) {
	if s.guard() != nil {
		return Snapshot{}, ErrInvalid
	}
	value, e := s.read()
	if e != nil || value.Owner != owner {
		return Snapshot{}, ErrInvalid
	}
	return value.Snapshot, nil
}
func (s Store) Lease(ctx context.Context, owner string, expected Snapshot, fn func() error) error {
	unlock, e := s.lock(ctx, false)
	if e != nil {
		return e
	}
	defer unlock()
	value, e := s.read()
	if e != nil || value.Owner != owner || value.Snapshot != expected || !value.Ready {
		return ErrInvalid
	}
	return fn()
}
func (s Store) Rotate(ctx context.Context, owner, oldEpoch, orientation string, fn func(int, int) error) (Snapshot, error) {
	unlock, e := s.lock(ctx, true)
	if e != nil {
		return Snapshot{}, e
	}
	defer unlock()
	value, e := s.read()
	w, h := Dimensions(orientation)
	if e != nil || value.Owner != owner || !ValidEpoch(oldEpoch) || w == 0 {
		return Snapshot{}, ErrInvalid
	}
	if value.Epoch != oldEpoch {
		if !value.Ready || ctx.Err() != nil {
			return Snapshot{}, ErrInvalid
		}
		return Snapshot{}, ErrStaleEpoch
	}
	id, e := nonce()
	if e != nil {
		return Snapshot{}, e
	}
	value.Snapshot = Snapshot{id, orientation, w, h, false}
	if e = s.write(value); e != nil {
		return Snapshot{}, e
	}
	if e = fn(w, h); e != nil {
		return value.Snapshot, e
	}
	value.Ready = true
	if e = s.write(value); e != nil {
		return Snapshot{}, e
	}
	return value.Snapshot, nil
}
