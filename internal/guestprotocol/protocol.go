// Package guestprotocol provides the first bounded guest control protocol.
// Transport identity must be established by the host from its assigned vsock.
package guestprotocol

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/ccycv/agents-cloud/internal/androidops"
	"github.com/ccycv/agents-cloud/internal/guestfile"
	"github.com/ccycv/agents-cloud/internal/guestpty"
)

const Version = 1
const MaxFrame = 64 * 1024
const MaxOutput = 16 * 1024

type Request struct {
	AndroidAction  *androidops.Request    `json:"android_action,omitempty"`
	NetworkObserve *NetworkObserveRequest `json:"network_observe,omitempty"`
	Android        *AndroidObserveRequest `json:"android,omitempty"`
	Network        *NetworkRebindRequest  `json:"network,omitempty"`
	Shutdown       *ShutdownRequest       `json:"shutdown,omitempty"`
	PTY            *guestpty.Request      `json:"pty,omitempty"`
	Discover       *guestpty.Discovery    `json:"discover,omitempty"`
	Version        int                    `json:"version"`
	ID             string                 `json:"id"`
	Op             string                 `json:"op"`
	Exec           *ExecRequest           `json:"exec,omitempty"`
	Clock          *ClockRequest          `json:"clock,omitempty"`
	File           *guestfile.Command     `json:"file,omitempty"`
}
type ClockRequest struct {
	UnixSeconds int64 `json:"unix_seconds"`
	Nanoseconds int32 `json:"nanoseconds"`
}

type ExecRequest struct {
	Argv           []string `json:"argv"`
	UID            *uint32  `json:"uid"`
	GID            *uint32  `json:"gid"`
	Env            []string `json:"env"`
	Cwd            string   `json:"cwd"`
	TimeoutMS      int      `json:"timeout_ms"`
	MaxOutputBytes int      `json:"max_output_bytes"`
}
type Response struct {
	NetworkState         *NetworkState             `json:"network_state,omitempty"`
	Android              *AndroidReadiness         `json:"android,omitempty"`
	AndroidProfileSHA256 string                    `json:"android_profile_sha256,omitempty"`
	AndroidBootID        string                    `json:"android_boot_id,omitempty"`
	Network              *NetworkRebindResult      `json:"network,omitempty"`
	NetworkBootID        string                    `json:"network_boot_id,omitempty"`
	Shutdown             *ShutdownResult           `json:"shutdown,omitempty"`
	ShutdownBootID       string                    `json:"shutdown_boot_id,omitempty"`
	PTY                  *guestpty.Result          `json:"pty,omitempty"`
	Discover             *guestpty.DiscoveryResult `json:"discover,omitempty"`
	PTYAgentEpoch        string                    `json:"pty_agent_epoch,omitempty"`
	Version              int                       `json:"version"`
	ID                   string                    `json:"id,omitempty"`
	Error                string                    `json:"error,omitempty"`
	Capabilities         []string                  `json:"capabilities,omitempty"`
	Exec                 *ExecResult               `json:"exec,omitempty"`
	Clock                *ClockRequest             `json:"clock,omitempty"`
	File                 *guestfile.Result         `json:"file,omitempty"`
}
type ExecResult struct {
	Stdout    []byte `json:"stdout,omitempty"`
	Stderr    []byte `json:"stderr,omitempty"`
	ExitCode  int    `json:"exit_code"`
	TimedOut  bool   `json:"timed_out"`
	Canceled  bool   `json:"canceled"`
	Truncated bool   `json:"truncated"`
}

func ReadFrame(r io.Reader, value any) error {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(header[:])
	if n == 0 || n > MaxFrame {
		return fmt.Errorf("invalid frame length %d", n)
	}
	data := make([]byte, int(n))
	if _, err := io.ReadFull(r, data); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(value); err != nil {
		return err
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return errors.New("trailing JSON data")
	}
	return nil
}
func WriteFrame(w io.Writer, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(data) == 0 || len(data) > MaxFrame {
		return errors.New("response exceeds frame limit")
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(data)))
	for _, part := range [][]byte{header[:], data} {
		for len(part) > 0 {
			n, err := w.Write(part)
			if err != nil {
				return err
			}
			if n == 0 {
				return io.ErrShortWrite
			}
			part = part[n:]
		}
	}
	return nil
}
