package streamdriver

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/guestfile"
	"github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/userclient"
)

// runFile uploads one random payload under a fresh name, then downloads it
// every step and compares it byte for byte. A session makes at most
// MaxTransfers transfers: each one leaves a retained row (1,024 per project),
// so the downloads are paced to spread them over Duration. The guest refuses to replace an
// existing name, so one session leaves exactly one file of PayloadBytes in
// the guest workspace; deleting the machine releases it.
func runFile(ctx context.Context, c Client, spec Spec, r *Result) error {
	data := make([]byte, spec.PayloadBytes)
	if _, err := rand.Read(data); err != nil {
		return err
	}
	f := &fileSession{c: c, spec: spec, r: r, name: "agents-cloud-stream-" + token(8), data: data, sum: guestfile.ContentHash(data)}
	start := time.Now()
	if err := f.transfer(ctx, false); err != nil {
		return err
	}
	r.Latency.Observe(time.Since(start).Seconds())
	r.Steps++
	r.Bytes += int64(len(data))
	deadline := time.Now().Add(spec.Duration)
	pace := max(spec.Interval, spec.Duration/time.Duration(spec.MaxTransfers-1))
	for transfers := 1; transfers < spec.MaxTransfers; transfers++ {
		start = time.Now()
		if err := f.transfer(ctx, true); err != nil {
			return err
		}
		r.Latency.Observe(time.Since(start).Seconds())
		r.Steps++
		r.Bytes += int64(len(data))
		if !time.Now().Before(deadline) {
			return nil
		}
		if err := sleep(ctx, pace); err != nil {
			return err
		}
	}
	return nil
}

type fileSession struct {
	c    Client
	spec Spec
	r    *Result
	name string
	data []byte
	sum  string
}

func (f *fileSession) bindingError(err error) error {
	if errors.Is(err, userclient.ErrTransferBinding) {
		f.r.IntegrityFailures++
		return errIntegrity
	}
	return err
}

// transfer runs one upload (get=false) or download (get=true) through its
// whole lifecycle, as shapebox user file-upload and file-download do.
func (f *fileSession) transfer(ctx context.Context, get bool) (err error) {
	ctx, cancel := context.WithTimeout(ctx, f.spec.StepTimeout)
	defer cancel()
	in := userclient.FileTransferInput{Action: "put", Name: f.name, Size: int64(len(f.data)), ContentSHA256: f.sum}
	if get {
		in = userclient.FileTransferInput{Action: "get", Name: f.name, MaxBytes: int64(len(f.data))}
	}
	request := "stream-" + token(12)
	t, err := f.c.CreateFileTransfer(ctx, request, f.spec.Project, f.spec.Machine, in)
	// A local pin write may fail after the server creates the transfer.
	// Never infer cleanup authority from an arbitrary failed response.
	id := t.ID
	if err != nil {
		var persistence *userclient.TransferPersistenceError
		if !errors.As(err, &persistence) || persistence.TransferID == "" {
			return f.bindingError(err)
		}
		id = persistence.TransferID
	}
	releaseNeeded := true
	defer func() {
		if !releaseNeeded {
			return
		}
		// Cancel a transfer that did not finish so it holds no guest staging.
		cleanup, end := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer end()
		f.c.FileTransferAction(cleanup, f.spec.Project, f.spec.Machine, id, "release")
	}()
	if err != nil {
		return err
	}
	t, err = f.c.FileTransferAction(ctx, f.spec.Project, f.spec.Machine, id, "prepare")
	if err != nil {
		return err
	}
	if t.Command == nil || t.Descriptor == nil || (!get && t.Phase != "allocated") || (get && t.Phase != "prepared") {
		return errProtocol
	}
	// A valid individual reply can still describe a different file or
	// incarnation. Extend the admission record before attaching, then verify
	// the terminal reply against the same command and descriptor.
	if err := f.c.PinFileTransfer(request, f.spec.Project, f.spec.Machine, t); err != nil {
		return f.bindingError(err)
	}
	ws, err := f.c.AttachFileTransfer(ctx, f.spec.Project, f.spec.Machine, t)
	if err != nil {
		return err
	}
	f.r.Streams++
	defer ws.CloseNow()
	ws.SetReadLimit(guestfilestream.MaxChunkBytes + guestfilestream.MaxMetadataBytes)
	s := newStream(ws)
	defer s.bound(ctx, f.spec.StepTimeout)()
	var received bytes.Buffer
	if get {
		err = guestfilestream.ReceivePayload(&received, s, *t.Descriptor)
	} else {
		err = guestfilestream.SendPayload(s, bytes.NewReader(f.data), *t.Descriptor)
	}
	var status guestfilestream.Status
	if err == nil {
		err = guestfilestream.ReadMetadata(s, &status)
	}
	if err != nil {
		if s.err != nil {
			return s.err
		}
		f.r.IntegrityFailures++
		return errIntegrity
	}
	if !status.ValidFor(*t.Command) || status.Descriptor == nil || *status.Descriptor != *t.Descriptor {
		f.r.IntegrityFailures++
		return errIntegrity
	}
	if get {
		if status.State != "streamed" || !bytes.Equal(received.Bytes(), f.data) {
			f.r.IntegrityFailures++
			return errIntegrity
		}
	} else if status.State != "prepared" {
		f.r.IntegrityFailures++
		return errIntegrity
	}
	// The gateway ends a completed stream with session_ended.
	_, cerr := s.Read(make([]byte, 1))
	got, ok := ReadClose(cerr)
	if !ok {
		if cerr == nil {
			return errProtocol
		}
		return cerr
	}
	if got.Category != "session_ended" {
		return cerr
	}
	f.r.closed(got)
	if get {
		// A lost release reply is ambiguous. Report it once without
		// automatically issuing another release in deferred cleanup.
		releaseNeeded = false
		t, err = f.c.FileTransferAction(ctx, f.spec.Project, f.spec.Machine, id, "release")
		if err != nil || t.Phase != "released" {
			return errRelease
		}
	} else {
		t, err = f.c.FileTransferAction(ctx, f.spec.Project, f.spec.Machine, id, "commit")
		if err != nil {
			return err
		}
		if t.Phase != "committed" || t.Receipt == nil || t.Receipt.State != "committed" {
			f.r.IntegrityFailures++
			return errIntegrity
		}
	}
	if err := f.c.PinFileTransfer(request, f.spec.Project, f.spec.Machine, t); err != nil {
		return f.bindingError(err)
	}
	releaseNeeded = false
	return nil
}
