//go:build !linux

package guestprobe

import (
	"context"
	"errors"
)

// UDPResult is what one bounded UDP load sent and received.
type UDPResult struct {
	PrimeReplyBytes int     `json:"prime_reply_bytes"`
	Sent            int     `json:"sent"`
	SendErrors      int     `json:"send_errors"`
	Replies         int     `json:"replies"`
	ElapsedSeconds  float64 `json:"elapsed_seconds"`
}

var errLinuxOnly = errors.New("lab-guest-probe sends only on Linux")

func SendFrames(string, []Frame) (int, error)           { return 0, errLinuxOnly }
func SendUDP(context.Context, Request) (UDPResult, error) { return UDPResult{}, errLinuxOnly }
