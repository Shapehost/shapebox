package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/userclient"
)

func userFileStreamCommand(args []string, out io.Writer) (result error) {
	action := args[0]
	flags := flag.NewFlagSet(action, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	home, _ := os.UserHomeDir()
	origin := flags.String("origin", "", "HTTPS origin")
	state := flags.String("state-dir", filepath.Join(home, ".shapebox"), "private state")
	ca := flags.String("ca-file", "", "CA PEM")
	dev := flags.Bool("dev-loopback", false, "literal loopback HTTP")
	project := flags.String("project", "", "project ID")
	machine := flags.String("machine", "", "machine ID")
	request := flags.String("request", "", "stable metadata-only retry name")
	name := flags.String("name", "", "guest workspace basename")
	input := flags.String("input", "", "regular upload file")
	output := flags.String("output", "", "new private download file")
	id := flags.String("transfer-id", "", "transfer ID")
	timeout := flags.Duration("timeout", 5*time.Minute, "overall timeout, at most 10 minutes")
	max := flags.Int64("max-bytes", guestfilestream.MaxFileBytes, "maximum download bytes")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *timeout < time.Second || *timeout > guestfilestream.MaxLifetime {
		return errors.New("invalid streaming file flags")
	}
	if action == "file-upload" {
		if *input == "" || *output != "" || *id != "" || *request == "" {
			return errors.New("file-upload requires --input --request and no output/transfer-id")
		}
	} else if action == "file-download" {
		if *output == "" || *input != "" || *id != "" || *request == "" {
			return errors.New("file-download requires --output --request and no input/transfer-id")
		}
	} else if *id == "" || *input != "" || *output != "" || *request != "" || *name != "" {
		return errors.New("file-transfer/file-cancel require --transfer-id only")
	}
	base, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(base, *timeout)
	defer cancel()
	var source *os.File
	var download *streamDownload
	in := userclient.FileTransferInput{Action: "get", Name: *name, MaxBytes: *max}
	if action == "file-upload" {
		f, size, hash, e := openStreamUpload(ctx, *input)
		if e != nil {
			return e
		}
		source = f
		defer f.Close()
		in = userclient.FileTransferInput{Action: "put", Name: *name, Size: size, ContentSHA256: hash}
	}
	if action == "file-download" {
		if *max < 1 || *max > guestfilestream.MaxFileBytes {
			return errors.New("invalid download bound")
		}
		d, e := newStreamDownload(*output)
		if e != nil {
			return e
		}
		download = d
		defer func() {
			if e := d.close(); result == nil {
				result = e
			}
		}()
	}
	c, e := userclient.Open(userclient.Config{Origin: *origin, StateDirectory: *state, CAFile: *ca, DevLoopback: *dev})
	if e != nil {
		return e
	}
	defer c.Close()
	var t userclient.FileTransfer
	if action == "file-transfer" || action == "file-cancel" {
		op := ""
		if action == "file-cancel" {
			op = "release"
		}
		t, e = c.FileTransferAction(ctx, *project, *machine, *id, op)
		if e != nil {
			return e
		}
		if e = json.NewEncoder(out).Encode(t); e != nil {
			return e
		}
		if action == "file-cancel" && t.Phase != "released" && t.Phase != "canceled" && t.Phase != "committed" {
			return errors.New("transfer cancellation pending; inspect exact transfer")
		}
		return nil
	}
	t, e = c.CreateFileTransfer(ctx, *request, *project, *machine, in)
	if e != nil {
		return e
	}
	// Emit metadata immediately: interrupted calls can inspect/cancel the exact ID.
	if e = json.NewEncoder(out).Encode(t); e != nil {
		return e
	}
	if t.Phase == "committed" && t.Receipt != nil && t.Receipt.State == "committed" && action == "file-upload" {
		// The admission metadata was encoded immediately above.
		return nil
	}
	t, e = continueFileTransfer(ctx, c, *project, *machine, t, "prepare")
	if e != nil {
		return e
	}
	if e = c.PinFileTransfer(*request, *project, *machine, t); e != nil {
		return e
	}
	if action == "file-upload" {
		if t.Phase == "committed" && t.Receipt != nil && t.Receipt.State == "committed" {
			return json.NewEncoder(out).Encode(t)
		}
		if t.Phase == "allocated" {
			_, e = c.StreamFileTransfer(ctx, *project, *machine, t, source, nil)
			if e != nil {
				return e
			}
		} else if t.Phase != "prepared" {
			return errors.New("upload stage is not writable or prepared; inspect transfer")
		}
		t, e = continueFileTransfer(ctx, c, *project, *machine, t, "commit")
		if e != nil {
			return e
		}
		if t.Phase != "committed" || t.Receipt == nil || t.Receipt.State != "committed" {
			return errors.New("upload commit not confirmed")
		}
	} else {
		if t.Phase != "prepared" {
			return errors.New("download not prepared; inspect transfer")
		}
		_, e = c.StreamFileTransfer(ctx, *project, *machine, t, nil, download.file)
		if e != nil {
			return e
		}
		if e = download.publish(); e != nil {
			publishErr := e
			// The verified spool belongs to this exact transfer. Cleanup has its
			// own bounded context and still obtains current authorization.
			cleanup, done := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			released, releaseErr := continueFileTransfer(cleanup, c, *project, *machine, t, "release")
			done()
			if releaseErr != nil || released.Phase != "released" || released.Receipt == nil || released.Receipt.State != "released" {
				return errors.New("download publication failed; guest staging may remain held, inspect/cancel transfer")
			}
			if e = json.NewEncoder(out).Encode(released); e != nil {
				return e
			}
			return publishErr
		}
		t, e = continueFileTransfer(ctx, c, *project, *machine, t, "release")
		if e != nil {
			return errors.New("download published; guest release unconfirmed, inspect/cancel transfer")
		}
		if t.Receipt == nil || t.Receipt.State != "released" {
			return errors.New("download published; guest release not confirmed")
		}
	}
	return json.NewEncoder(out).Encode(t)
}

// Discovery may add the command, and preparation may add the descriptor.
// Once known, both must survive retries and terminal replies. The client
// validates each reply on its own, including its receipt digests.
func continueFileTransfer(ctx context.Context, c *userclient.Client, project, machine string, prior userclient.FileTransfer, action string) (userclient.FileTransfer, error) {
	next, err := c.FileTransferAction(ctx, project, machine, prior.ID, action)
	if err != nil {
		return userclient.FileTransfer{}, err
	}
	if next.Input != prior.Input ||
		(prior.Command != nil && (next.Command == nil || *next.Command != *prior.Command)) ||
		(prior.Descriptor != nil && (next.Descriptor == nil || *next.Descriptor != *prior.Descriptor)) {
		return userclient.FileTransfer{}, errors.New("transfer binding changed; inspect transfer before retry")
	}
	return next, nil
}
