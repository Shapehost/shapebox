package decoderobserver

import (
	"bytes"
	"errors"
	"io"
	"time"
)

// Reader receives supervisor replies on a deadline-capable private stream.
type Reader interface {
	io.Reader
	SetReadDeadline(time.Time) error
}

// Writer sends receipts. The caller closes it to signal journal completion.
type Writer interface {
	io.WriteCloser
	SetWriteDeadline(time.Time) error
}

type transport struct {
	in       Reader
	out      Writer
	deadline time.Time
}

var errTransport = errors.New("decoder observer exchange failed")

func newTransport(in Reader, out Writer, deadline time.Time) (*transport, error) {
	if in == nil || out == nil || !time.Now().Before(deadline) {
		return nil, errTransport
	}
	// The entire observation shares one budget, including the ready reply.
	if in.SetReadDeadline(deadline) != nil || out.SetWriteDeadline(deadline) != nil {
		return nil, errTransport
	}
	return &transport{in: in, out: out, deadline: deadline}, nil
}

func (tr *transport) exchange(boundary, digest string, frame []byte) error {
	if !time.Now().Before(tr.deadline) {
		return errTransport
	}
	switch boundary {
	case "ready":
		if frame != nil {
			return errTransport
		}
	case "begin", "write", "seal":
		if len(frame) < 2 || len(frame) > 65536 || frame[len(frame)-1] != '\n' || bytes.ContainsAny(frame[:len(frame)-1], "\r\n") {
			return errTransport
		}
		if n, err := tr.out.Write(frame); err != nil || n != len(frame) {
			return errTransport
		}
	default:
		return errTransport
	}
	// Read only this reply. Treat even a final read accompanied by an error
	// as a failed exchange, and never propagate stream diagnostics.
	want := boundary + " " + digest + "\n"
	reply := make([]byte, len(want))
	for offset := 0; offset < len(reply); {
		if !time.Now().Before(tr.deadline) {
			return errTransport
		}
		n, err := tr.in.Read(reply[offset:])
		if err != nil || n <= 0 || n > len(reply)-offset {
			return errTransport
		}
		offset += n
	}
	if string(reply) != want || !time.Now().Before(tr.deadline) {
		return errTransport
	}
	return nil
}
