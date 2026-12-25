//go:build linux

package main

import (
	"context"
	"net"
	"os"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"golang.org/x/sys/unix"
)

// Check the original descriptor before FileConn changes its blocking mode.
// A Unix listener, datagram or packet socket cannot carry this exchange.
func previewOperatorStream(input *os.File) (*net.UnixConn, error) {
	if input == nil {
		return nil, errPreviewOperator
	}
	raw, err := input.SyscallConn()
	if err != nil {
		return nil, errPreviewOperator
	}
	var connected bool
	if err := raw.Control(func(fd uintptr) {
		kind, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TYPE)
		if err != nil || kind != unix.SOCK_STREAM {
			return
		}
		peer, err := unix.Getpeername(int(fd))
		_, local := peer.(*unix.SockaddrUnix)
		connected = err == nil && local
	}); err != nil || !connected {
		return nil, errPreviewOperator
	}
	conn, err := net.FileConn(input)
	if err != nil {
		return nil, errPreviewOperator
	}
	stream, ok := conn.(*net.UnixConn)
	if !ok {
		conn.Close()
		return nil, errPreviewOperator
	}
	return stream, nil
}

func previewOperatorCommand(args []string, input *os.File) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	opts, err := parsePreviewOperator(args)
	if err != nil {
		return errPreviewOperator
	}
	conn, err := previewOperatorStream(input)
	if err != nil {
		return errPreviewOperator
	}
	// The responder owns the duplicate. Closing the original permits EOF
	// at the client as soon as the responder closes its connection.
	if input.Close() != nil {
		conn.Close()
		return errPreviewOperator
	}
	if machines.AnswerCustomerPreviewOperator(ctx, conn, opts.review, opts.pin, opts.floor) != nil {
		return errPreviewOperator
	}
	return nil
}
