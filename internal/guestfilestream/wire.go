package guestfilestream

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"io"
	"reflect"
)

// Metadata frames are strict JSON with a length checked before allocation.
// Callers must additionally validate the decoded contract and authority.
func WriteMetadata(w io.Writer, value any) error {
	b, err := json.Marshal(value)
	if err != nil || len(b) == 0 || len(b) > MaxMetadataBytes || b[0] != '{' {
		return ErrInvalid
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(b)))
	if err = writeAll(w, header[:]); err != nil {
		return err
	}
	return writeAll(w, b)
}
func ReadMetadata(r io.Reader, value any) error {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return err
	}
	size := binary.BigEndian.Uint32(header[:])
	if size == 0 || size > MaxMetadataBytes {
		return ErrInvalid
	}
	b := make([]byte, int(size))
	if err := readFrameBody(r, b); err != nil {
		return err
	}
	if len(bytes.TrimSpace(b)) == 0 || bytes.TrimSpace(b)[0] != '{' {
		return ErrInvalid
	}
	destination := reflect.ValueOf(value)
	if destination.Kind() != reflect.Pointer || destination.IsNil() || !destination.Elem().CanSet() {
		return ErrInvalid
	}
	fresh := reflect.New(destination.Elem().Type())
	// Match field names exactly, including nested commands and receipts.
	// v2 also rejects duplicate names and invalid UTF-8 before dispatch.
	if jsonv2.Unmarshal(b, fresh.Interface(), jsonv2.RejectUnknownMembers(true)) != nil {
		return ErrInvalid
	}
	// Optional fields omitted by the sender must not retain a previous frame's
	// authority or state. Invalid frames leave the destination untouched.
	destination.Elem().Set(fresh.Elem())
	return nil
}

// Once a nonempty frame has been declared, even a disconnect before
// its first body byte is truncation. io.Pipe treats io.EOF as success.
func readFrameBody(r io.Reader, body []byte) error {
	_, err := io.ReadFull(r, body)
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if n < 0 || n > len(b) {
			return io.ErrShortWrite
		}
		b = b[n:]
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

// readSource fills one chunk without losing an interruption returned with
// its final bytes (io.ReadFull discards that error). Allow temporary empty
// reads but bound a stalled source, including the final one-byte EOF probe.
func readSource(source io.Reader, dst []byte) (int, error) {
	const maxEmptyReads = 100
	filled, empty := 0, 0
	for filled < len(dst) {
		n, err := source.Read(dst[filled:])
		if n < 0 || n > len(dst)-filled {
			return filled, ErrInvalid
		}
		filled += n
		if err != nil {
			return filled, err
		}
		if n > 0 {
			empty = 0
			continue
		}
		empty++
		if empty >= maxEmptyReads {
			return filled, io.ErrNoProgress
		}
	}
	return filled, nil
}

// SendPayload emits ordered offset/length frames and an explicit zero-length
// terminal frame only after checking the complete descriptor. It uses one fixed
// buffer. Source must terminate at descriptor.Size; extra bytes are an error.
// These helpers own no goroutines. The transport owner must set deadlines and
// close its connections on cancellation, then join before releasing its slot.
func SendPayload(w io.Writer, source io.Reader, descriptor Descriptor) error {
	if _, err := descriptor.SHA256(); err != nil {
		return err
	}
	buffer := make([]byte, MaxChunkBytes)
	hash := sha256.New()
	var offset int64
	for offset < descriptor.Size {
		want := min(int64(len(buffer)), descriptor.Size-offset)
		n, err := readSource(source, buffer[:int(want)])
		if err == io.EOF {
			if int64(n) != descriptor.Size-offset {
				return io.ErrUnexpectedEOF
			}
		} else if err != nil {
			return err
		}
		hash.Write(buffer[:n])
		if err = writeChunk(w, offset, buffer[:n]); err != nil {
			return err
		}
		offset += int64(n)
	}
	var extra [1]byte
	n, err := readSource(source, extra[:])
	if err != nil && err != io.EOF {
		return err
	}
	if n != 0 || err != io.EOF {
		return ErrInvalid
	}
	if hex.EncodeToString(hash.Sum(nil)) != descriptor.ContentSHA256 {
		return ErrInvalid
	}
	return writeChunk(w, offset, nil)
}
func writeChunk(w io.Writer, offset int64, b []byte) error {
	var header [12]byte
	binary.BigEndian.PutUint64(header[:8], uint64(offset))
	binary.BigEndian.PutUint32(header[8:], uint32(len(b)))
	if err := writeAll(w, header[:]); err != nil {
		return err
	}
	return writeAll(w, b)
}

// ReceivePayload validates frame offsets, total size and the full digest. The
// destination must be private staging: an error can leave partial bytes there.
// The terminal frame ends this payload, not the connection; a subsequent receipt
// is allowed. Publication always requires a separate authorized Commit.
func ReceivePayload(destination io.Writer, r io.Reader, descriptor Descriptor) error {
	if _, err := descriptor.SHA256(); err != nil {
		return err
	}
	buffer := make([]byte, MaxChunkBytes)
	hash := sha256.New()
	var offset int64
	for {
		var header [12]byte
		if _, err := io.ReadFull(r, header[:]); err != nil {
			if err == io.EOF {
				// EOF is not a verified terminal frame. In particular, forwarding
				// it through io.Pipe must not convert failure to clean EOF.
				return io.ErrUnexpectedEOF
			}
			return err
		}
		sequence := binary.BigEndian.Uint64(header[:8])
		size := binary.BigEndian.Uint32(header[8:])
		if sequence != uint64(offset) || size > MaxChunkBytes || int64(size) > descriptor.Size-offset {
			return ErrInvalid
		}
		if size == 0 {
			if offset != descriptor.Size || hex.EncodeToString(hash.Sum(nil)) != descriptor.ContentSHA256 {
				return ErrInvalid
			}
			return nil
		}
		if err := readFrameBody(r, buffer[:int(size)]); err != nil {
			return err
		}
		hash.Write(buffer[:int(size)])
		if err := writeAll(destination, buffer[:int(size)]); err != nil {
			return err
		}
		offset += int64(size)
	}
}
