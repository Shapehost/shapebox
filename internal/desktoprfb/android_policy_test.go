package desktoprfb

import (
	"bytes"
	"encoding/binary"
	"github.com/shapehost/shapebox/internal/guestdesktop"
	"testing"
)

func TestAndroidHandshakeRequiresExactAuthorizedPolicy(t *testing.T) {
	for _, test := range []struct {
		policy        guestdesktop.Policy
		width, height uint16
		ok            bool
	}{{guestdesktop.AndroidPolicy(), 720, 1280, true}, {guestdesktop.FixedPolicy(), 1280, 800, true}, {guestdesktop.FixedPolicy(), 720, 1280, false}, {guestdesktop.AndroidPolicy(), 1280, 800, false}, {guestdesktop.AndroidPolicy(), 720, 1279, false}} {
		server := append([]byte{}, version...)
		server = append(server, 1, 1, 0, 0, 0, 0)
		header := make([]byte, 24)
		binary.BigEndian.PutUint16(header, test.width)
		binary.BigEndian.PutUint16(header[2:], test.height)
		copy(header[4:20], pixelFormat)
		server = append(server, header...)
		client := append(append([]byte{}, version...), 1, 1)
		var browser, guest bytes.Buffer
		w, h, e := handshakePolicy(splitRW{bytes.NewReader(client), &browser}, splitRW{bytes.NewReader(server), &guest}, &test.policy)
		if (e == nil) != test.ok {
			t.Fatal(test, e)
		}
		if test.ok && (w != test.width || h != test.height) {
			t.Fatal(w, h)
		}
		if !test.ok && browser.Len() > 18 {
			t.Fatal("foreign ServerInit leaked")
		}
	}
}
