package desktoprfb

import (
	"bytes"
	"encoding/binary"
	"io"
)

func copyClient(dst io.Writer, src io.Reader, mode Mode, width, height uint16) error {
	if mode != ModeView && mode != ModeControl {
		return ErrProtocol
	}
	for {
		var message [20]byte
		if _, e := io.ReadFull(src, message[:1]); e != nil {
			return e
		}
		var size int
		switch message[0] {
		case 0:
			size = 20 // SetPixelFormat, fixed little-endian true-color only.
		case 2:
			if _, e := io.ReadFull(src, message[1:4]); e != nil {
				return e
			}
			count := binary.BigEndian.Uint16(message[2:4])
			if message[1] != 0 || count > 64 {
				return ErrProtocol
			}
			// Consume the complete bounded list, but advertise only Raw to the guest.
			// noVNC supports Raw regardless of its preferred compressed encodings.
			var encodings [256]byte
			if _, e := io.ReadFull(src, encodings[:int(count)*4]); e != nil {
				return e
			}
			if e := writeFull(dst, []byte{2, 0, 0, 1, 0, 0, 0, 0}); e != nil {
				return e
			}
			continue
		case 3:
			size = 10 // FramebufferUpdateRequest
		case 4:
			if mode != ModeControl {
				return ErrProtocol
			}
			size = 8
		case 5:
			if mode != ModeControl {
				return ErrProtocol
			}
			size = 6
		default:
			return ErrProtocol // Clipboard and all extension/input dialects.
		}
		if _, e := io.ReadFull(src, message[1:size]); e != nil {
			return e
		}
		switch message[0] {
		case 0:
			if !bytes.Equal(message[1:4], []byte{0, 0, 0}) || !bytes.Equal(message[4:20], clientPixelFormat) {
				return ErrProtocol
			}
		case 3:
			x, y := uint32(binary.BigEndian.Uint16(message[2:4])), uint32(binary.BigEndian.Uint16(message[4:6]))
			w, h := uint32(binary.BigEndian.Uint16(message[6:8])), uint32(binary.BigEndian.Uint16(message[8:10]))
			if message[1] > 1 || w == 0 || h == 0 || x+w > uint32(width) || y+h > uint32(height) {
				return ErrProtocol
			}
		case 4:
			if message[1] > 1 || message[2] != 0 || message[3] != 0 {
				return ErrProtocol
			}
		case 5:
			if message[1]&0x80 != 0 || binary.BigEndian.Uint16(message[2:4]) >= width || binary.BigEndian.Uint16(message[4:6]) >= height {
				return ErrProtocol
			}
		}
		if e := writeFull(dst, message[:size]); e != nil {
			return e
		}
	}
}
