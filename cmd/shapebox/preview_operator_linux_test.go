//go:build linux

package main

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPreviewOperatorStream(t *testing.T) {
	for name, kind := range map[string]int{"stream": unix.SOCK_STREAM, "datagram": unix.SOCK_DGRAM, "packet": unix.SOCK_SEQPACKET} {
		t.Run(name, func(t *testing.T) {
			pair, err := unix.Socketpair(unix.AF_UNIX, kind|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			input := os.NewFile(uintptr(pair[0]), "operator")
			defer input.Close()
			defer unix.Close(pair[1])
			conn, err := previewOperatorStream(input)
			if kind != unix.SOCK_STREAM {
				if err != errPreviewOperator || conn != nil {
					t.Fatal("non-stream socket accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			conn.Close()
		})
	}
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	unconnected := os.NewFile(uintptr(fd), "unconnected")
	defer unconnected.Close()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	for _, input := range []*os.File{nil, unconnected, reader} {
		if conn, err := previewOperatorStream(input); err != errPreviewOperator || conn != nil {
			t.Fatal("accepted invalid operator input")
		}
	}
}
