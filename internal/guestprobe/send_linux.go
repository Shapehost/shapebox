//go:build linux

package guestprobe

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"time"

	"golang.org/x/sys/unix"
)

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// SendFrames writes each frame once on iface through an AF_PACKET raw socket
// (guest root has CAP_NET_RAW). It returns how many frames were written.
func SendFrames(iface string, frames []Frame) (int, error) {
	ifi, e := net.InterfaceByName(iface)
	if e != nil {
		return 0, e
	}
	fd, e := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	if e != nil {
		return 0, e
	}
	defer unix.Close(fd)
	sent := 0
	for _, f := range frames {
		addr := &unix.SockaddrLinklayer{Protocol: htons(f.EtherType), Ifindex: ifi.Index, Halen: 6}
		copy(addr.Addr[:], f.Data[0:6])
		if e = unix.Sendto(fd, f.Data, 0, addr); e != nil {
			return sent, e
		}
		sent++
		time.Sleep(2 * time.Millisecond)
	}
	return sent, nil
}

// UDPResult is what one bounded UDP load sent and received.
type UDPResult struct {
	PrimeReplyBytes int     `json:"prime_reply_bytes"`
	Sent            int     `json:"sent"`
	SendErrors      int     `json:"send_errors"`
	Replies         int     `json:"replies"`
	ElapsedSeconds  float64 `json:"elapsed_seconds"`
}

// SendUDP opens one UDP flow to r.UDPTarget, sends a DNS query and waits up
// to 2 s for its answer (so the flow is replied), then sends r.UDPSize-byte
// datagrams on the same socket at r.UDPRate per second for r.UDPDuration.
// Datagrams larger than the path MTU are fragmented by the guest kernel
// (IP_PMTUDISC_DONT).
func SendUDP(ctx context.Context, r Request) (UDPResult, error) {
	var out UDPResult
	c, e := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(r.UDPTarget))
	if e != nil {
		return out, e
	}
	defer c.Close()
	raw, e := c.SyscallConn()
	if e != nil {
		return out, e
	}
	var se error
	if e = raw.Control(func(fd uintptr) {
		se = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DONT)
	}); e != nil || se != nil {
		return out, errors.Join(e, se)
	}
	q, _ := DNSQuery(0x6c37, r.PrimeName)
	if _, e = c.Write(q); e != nil {
		return out, e
	}
	buf := make([]byte, 2048)
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, e := c.Read(buf)
	if e != nil || n < 12 || binary.BigEndian.Uint16(buf) != 0x6c37 {
		return out, errors.New("the priming DNS query got no answer: the flow is not replied")
	}
	out.PrimeReplyBytes = n
	done := make(chan int, 1)
	_ = c.SetReadDeadline(time.Now().Add(r.UDPDuration + 2*time.Second))
	go func() {
		replies := 0
		for {
			if _, e := c.Read(buf); e != nil {
				done <- replies
				return
			}
			replies++
		}
	}()
	payload := make([]byte, r.UDPSize)
	start := time.Now()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for ctx.Err() == nil {
		elapsed := time.Since(start)
		if elapsed >= r.UDPDuration {
			break
		}
		due := int(elapsed.Seconds()*float64(r.UDPRate)) + 1
		for out.Sent+out.SendErrors < due {
			if _, e := c.Write(payload); e != nil {
				out.SendErrors++
			} else {
				out.Sent++
			}
		}
		<-tick.C
	}
	out.ElapsedSeconds = time.Since(start).Seconds()
	_ = c.SetReadDeadline(time.Now())
	out.Replies = <-done
	return out, nil
}
