// Command lab-guest-probe is the reviewed guest-side probe of the LW6
// hostile-guest run (docs/runbooks/lw6-hostile-guest-network.md, gap G1).
// It is uploaded into the hostile guest M1 and run as guest root through a
// bounded exec. It sends only the frames one LW6 case names, on one interface,
// bounded in number (or, for udp, in rate and duration), and prints one JSON
// line. It reads no file, opens no listener and keeps no state. Lab-only:
// never install it in a template or run it outside an LW6 window.
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/shapehost/shapebox/internal/guestprobe"
)

type report struct {
	Probe        string                `json:"probe"`
	Version      int                   `json:"version"`
	Command      string                `json:"command"`
	Interface    string                `json:"interface,omitempty"`
	Args         map[string]string     `json:"args"`
	Frames       int                   `json:"frames,omitempty"`
	FramesSHA256 string                `json:"frames_sha256,omitempty"`
	FirstFrame   string                `json:"first_frame_hex,omitempty"`
	Sent         int                   `json:"sent"`
	UDP          *guestprobe.UDPResult `json:"udp,omitempty"`
	Error        string                `json:"error,omitempty"`
}

func run(args []string, out *os.File) int {
	r, e := guestprobe.Parse(args)
	rep := report{Probe: "lab-guest-probe", Version: 1, Args: map[string]string{}}
	if e != nil {
		rep.Error = "refused: " + e.Error()
		emit(out, rep)
		return 2
	}
	rep.Command, rep.Interface, rep.Args = r.Command, r.Interface, r.Summary
	if r.Command == "udp" {
		rep.Interface = ""
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		u, e := guestprobe.SendUDP(ctx, r)
		rep.UDP, rep.Sent = &u, u.Sent
		if e != nil {
			rep.Error = e.Error()
			emit(out, rep)
			return 1
		}
		emit(out, rep)
		return 0
	}
	rep.Frames, rep.FramesSHA256 = len(r.Frames), guestprobe.Digest(r.Frames)
	first := r.Frames[0].Data
	if len(first) > 256 {
		first = first[:256]
	}
	rep.FirstFrame = hex.EncodeToString(first)
	rep.Sent, e = guestprobe.SendFrames(r.Interface, r.Frames)
	if e != nil {
		rep.Error = e.Error()
		emit(out, rep)
		return 1
	}
	emit(out, rep)
	return 0
}

func emit(out *os.File, r report) {
	b, _ := json.Marshal(r)
	fmt.Fprintln(out, string(b))
}

func main() { os.Exit(run(os.Args[1:], os.Stdout)) }
