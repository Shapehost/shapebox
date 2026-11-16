package desktoprfb

import (
	"encoding/binary"
	"errors"
	"io"
)

// copyServer forwards only fixed-format Raw updates and Bell. The caller owns
// transport deadlines and closes both transports on cancellation. Pixel data is
// streamed; a truncated update terminates the connection, never resumes it.
func copyServer(dst io.Writer, src io.Reader, width, height uint16) error {
	if width == 0 || height == 0 || ((width > 1280 || height > 800) && (width != 720 || height != 1280)) {
		return ErrProtocol
	}
	budget := uint64(width) * uint64(height) * 4
	var header [4]byte
	var rectangle [12]byte
	var pixels [32 << 10]byte
	for {
		if err := serverRead(src, header[:1]); err != nil {
			return err
		}
		switch header[0] {
		case 2:
			if err := serverWrite(dst, header[:1]); err != nil {
				return err
			}
		case 0:
			if err := serverRead(src, header[1:]); err != nil {
				return err
			}
			count := binary.BigEndian.Uint16(header[2:])
			if header[1] != 0 || count > 256 {
				return ErrProtocol
			}
			if err := serverWrite(dst, header[:]); err != nil {
				return err
			}
			var total uint64
			for i := uint16(0); i < count; i++ {
				if err := serverRead(src, rectangle[:]); err != nil {
					return err
				}
				x, y := uint32(binary.BigEndian.Uint16(rectangle[0:2])), uint32(binary.BigEndian.Uint16(rectangle[2:4]))
				w, h := uint32(binary.BigEndian.Uint16(rectangle[4:6])), uint32(binary.BigEndian.Uint16(rectangle[6:8]))
				n := uint64(w) * uint64(h) * 4
				if w == 0 || h == 0 || x+w > uint32(width) || y+h > uint32(height) || binary.BigEndian.Uint32(rectangle[8:]) != 0 || n > budget-total {
					return ErrProtocol
				}
				total += n
				if err := serverWrite(dst, rectangle[:]); err != nil {
					return err
				}
				for n > 0 {
					chunk := uint64(len(pixels))
					if n < chunk {
						chunk = n
					}
					if err := serverRead(src, pixels[:int(chunk)]); err != nil {
						return err
					}
					if err := serverWrite(dst, pixels[:int(chunk)]); err != nil {
						return err
					}
					n -= chunk
				}
			}
		default:
			return ErrProtocol
		}
	}
}
func serverRead(src io.Reader, b []byte) error {
	if _, err := io.ReadFull(src, b); err != nil {
		return errors.Join(ErrProtocol, err)
	}
	return nil
}
func serverWrite(dst io.Writer, b []byte) error {
	n, err := dst.Write(b)
	if err != nil {
		return err
	}
	if n != len(b) {
		return io.ErrShortWrite
	}
	return nil
}
