// Lab-only GET spool replay client. Payload bytes never enter output or logs.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/userclient"
	"hash"
	"io"
	"net"
	"net/url"
	"os"
	"time"
)

var invalid = errors.New("replay client failed")

type sink struct {
	ctx       context.Context
	hash      hash.Hash
	count     int64
	partial   bool
	announced bool
	transfer  string
	out       io.Writer
}

func (s *sink) Write(b []byte) (int, error) {
	if len(b) > guestfilestream.MaxChunkBytes || s.count+int64(len(b)) > guestfilestream.MaxFileBytes {
		return 0, invalid
	}
	if s.ctx.Err() != nil {
		return 0, s.ctx.Err()
	}
	n, e := s.hash.Write(b)
	s.count += int64(n)
	if e != nil {
		return n, e
	}
	if s.partial && !s.announced && s.count >= guestfilestream.MaxChunkBytes {
		s.announced = true
		if e = json.NewEncoder(s.out).Encode(map[string]any{"stage": "partial", "transfer_id": s.transfer, "bytes": s.count}); e != nil {
			return n, e
		}
		<-s.ctx.Done()
		return n, s.ctx.Err()
	}
	return n, nil
}
func run() error {
	mode := flag.String("mode", "", "prepare, partial, read or release")
	origin := flag.String("origin", "", "TLS loopback origin")
	ca := flag.String("ca-file", "", "CA")
	state := flag.String("state-dir", "", "profile")
	project := flag.String("project", "", "project")
	machine := flag.String("machine", "", "machine")
	request := flag.String("request", "", "stable request")
	name := flag.String("name", "", "guest name")
	identifier := flag.String("transfer-id", "", "existing transfer")
	flag.Parse()
	u, e := url.Parse(*origin)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || net.ParseIP(u.Hostname()) == nil || !net.ParseIP(u.Hostname()).IsLoopback() {
		return invalid
	}
	if *mode != "prepare" && *mode != "partial" && *mode != "read" && *mode != "release" {
		return invalid
	}
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	c, e := userclient.Open(userclient.Config{Origin: *origin, CAFile: *ca, StateDirectory: *state})
	if e != nil {
		return invalid
	}
	defer c.Close()
	return replay(ctx, c, *mode, *project, *machine, *request, *name, *identifier, os.Stdout)
}

func replay(ctx context.Context, c *userclient.Client, mode, project, machine, request, name, identifier string, out io.Writer) error {
	encoder := json.NewEncoder(out)
	if mode == "prepare" {
		if identifier != "" || request == "" || name == "" {
			return invalid
		}
		t, e := c.CreateFileTransfer(ctx, request, project, machine, userclient.FileTransferInput{Action: "get", Name: name, MaxBytes: guestfilestream.MaxFileBytes})
		if e != nil {
			return invalid
		}
		if e = encoder.Encode(map[string]any{"stage": "admitted", "transfer": t}); e != nil {
			return e
		}
		t, e = c.FileTransferAction(ctx, project, machine, t.ID, "prepare")
		if e != nil || t.Phase != "prepared" || c.PinFileTransfer(request, project, machine, t) != nil || c.VerifyPinnedFileTransfer(project, machine, t) != nil {
			return invalid
		}
		return encoder.Encode(map[string]any{"stage": "prepared", "transfer": t})
	}
	if identifier == "" || request != "" || name != "" {
		return invalid
	}
	t, e := c.FileTransferAction(ctx, project, machine, identifier, "")
	if e != nil || t.Input.Action != "get" || c.VerifyPinnedFileTransfer(project, machine, t) != nil {
		return invalid
	}
	if mode == "release" {
		t, e = c.FileTransferAction(ctx, project, machine, identifier, "release")
		if e != nil || t.Phase != "released" || c.VerifyPinnedFileTransfer(project, machine, t) != nil {
			return invalid
		}
		return encoder.Encode(map[string]any{"stage": "released", "transfer": t})
	}
	if t.Phase != "prepared" || t.Descriptor == nil || (mode == "partial" && t.Descriptor.Size <= guestfilestream.MaxChunkBytes) {
		return invalid
	}
	dst := &sink{ctx: ctx, hash: sha256.New(), partial: mode == "partial", transfer: t.ID, out: out}
	status, e := c.StreamFileTransfer(ctx, project, machine, t, nil, dst)
	if e != nil || mode == "partial" || dst.count != t.Descriptor.Size || hex.EncodeToString(dst.hash.Sum(nil)) != t.Descriptor.ContentSHA256 || !status.ValidFor(*t.Command) {
		return invalid
	}
	return encoder.Encode(map[string]any{"stage": "streamed", "transfer_id": t.ID, "bytes": dst.count, "sha256": hex.EncodeToString(dst.hash.Sum(nil)), "status": status})
}
func main() {
	if run() != nil {
		os.Stderr.WriteString("file stream replay client failed\n")
		os.Exit(1)
	}
}
