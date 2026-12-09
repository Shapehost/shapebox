package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/guestfile"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/userclient"
	"golang.org/x/sys/unix"
)

// Keep a directory descriptor after walking every component without symlinks.
func fileParent(path string) (int, string, error) {
	absolute, err := filepath.Abs(path)
	if err != nil || path == "" {
		return -1, "", errors.New("file path required")
	}
	parts := strings.Split(strings.TrimPrefix(absolute, "/"), "/")
	name := parts[len(parts)-1]
	if name == "" || name == "." || name == ".." {
		return -1, "", errors.New("regular file path required")
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, "", err
	}
	for _, part := range parts[:len(parts)-1] {
		next, e := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		unix.Close(fd)
		if e != nil {
			return -1, "", errors.New("unsafe file parent")
		}
		fd = next
	}
	return fd, name, nil
}
func readUpload(path string) ([]byte, error) {
	dir, name, err := fileParent(path)
	if err != nil {
		return nil, err
	}
	defer unix.Close(dir)
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.New("cannot open regular input file")
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > guestfile.MaxFileBytes {
		return nil, errors.New("input must be a regular file of at most 32 KiB")
	}
	data, err := io.ReadAll(io.LimitReader(f, guestfile.MaxFileBytes+1))
	if err != nil || len(data) > guestfile.MaxFileBytes {
		return nil, errors.New("input file exceeds bound or cannot be read")
	}
	after, err := f.Stat()
	if err != nil || !after.Mode().IsRegular() || after.Size() != st.Size() || int64(len(data)) != st.Size() || !after.ModTime().Equal(st.ModTime()) {
		return nil, errors.New("input file changed while reading")
	}
	return data, nil
}
func writeDownload(path string, data []byte) error {
	if len(data) > guestfile.MaxFileBytes {
		return errors.New("download exceeds bound")
	}
	dir, name, err := fileParent(path)
	if err != nil {
		return err
	}
	defer unix.Close(dir)
	fd, err := unix.Openat(dir, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return errors.New("output must be a new file; existing paths are never overwritten")
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	if err = f.Chmod(0600); err != nil {
		return err
	}
	if _, err = f.Write(data); err != nil {
		return errors.New("download write failed; inspect new output file")
	}
	if err = f.Sync(); err != nil {
		return errors.New("download sync failed; inspect new output file")
	}
	if err = f.Close(); err != nil {
		return err
	}
	return unix.Fsync(dir)
}
func userFileCommand(args []string, out io.Writer) error {
	action := args[0]
	flags := flag.NewFlagSet(action, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	home, _ := os.UserHomeDir()
	origin := flags.String("origin", "", "HTTPS origin")
	state := flags.String("state-dir", filepath.Join(home, ".agents-cloud-user"), "private state")
	ca := flags.String("ca-file", "", "CA PEM")
	dev := flags.Bool("dev-loopback", false, "literal loopback HTTP")
	project := flags.String("project", "", "project ID")
	machine := flags.String("machine", "", "machine ID")
	request := flags.String("request", "", "stable request name for exact retries")
	name := flags.String("name", "", "guest workspace basename")
	input := flags.String("input", "", "bounded regular upload file")
	output := flags.String("output", "", "new private download file")
	id := flags.String("file-id", "", "existing file operation ID")
	timeout := flags.Duration("timeout", 2*time.Minute, "overall timeout")
	interval := flags.Duration("interval", time.Second, "poll interval 1s..30s")
	operationTimeout := flags.Int("operation-timeout-ms", 30000, "guest operation timeout 1..30000ms")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 {
		return errors.New("invalid file command flags")
	}
	if *timeout < time.Second || *timeout > 30*time.Minute || *interval < time.Second || *interval > 30*time.Second {
		return errors.New("invalid file timeout or poll interval")
	}
	if action == "file-put" && (*input == "" || *output != "" || *id != "") {
		return errors.New("file-put requires --input and no --output or --file-id")
	}
	if action == "file-get" && (*output == "" || *input != "" || *id != "") {
		return errors.New("file-get requires --output and no --input or --file-id")
	}
	if action == "file-result" && (*id == "" || *input != "" || *name != "" || *request != "") {
		return errors.New("file-result requires --file-id; --output is optional")
	}
	if action != "file-result" && (!guestfile.ValidName(*name) || *operationTimeout < 1 || *operationTimeout > guestfile.MaxTimeoutMS) {
		return errors.New("invalid guest file name or operation timeout")
	}
	var bytes []byte
	var err error
	if action == "file-put" {
		bytes, err = readUpload(*input)
		if err != nil {
			return err
		}
	}
	c, err := userclient.Open(userclient.Config{Origin: *origin, StateDirectory: *state, CAFile: *ca, DevLoopback: *dev})
	if err != nil {
		return err
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	fileID := *id
	if action != "file-result" {
		in := userclient.FileInput{Action: guestfile.ActionGet, Name: *name, TimeoutMS: *operationTimeout}
		if action == "file-put" {
			in.Action = guestfile.ActionPut
			in.Data = bytes
			in.Size = len(bytes)
			in.ContentSHA256 = guestfile.ContentHash(bytes)
		}
		raw, e := c.File(ctx, *request, *project, *machine, in)
		if e != nil {
			return e
		}
		var admitted struct {
			File machines.FileRecord `json:"file"`
		}
		if json.Unmarshal(raw, &admitted) != nil || admitted.File.ID == "" {
			return errors.New("invalid file admission")
		}
		fileID = admitted.File.ID
	}
	raw, err := c.WaitFile(ctx, *project, *machine, fileID, *interval)
	if err != nil {
		return err
	}
	var record machines.FileRecord
	if json.Unmarshal(raw, &record) != nil {
		return errors.New("invalid file receipt")
	}
	if record.Status == "completed" && (record.Result == nil || record.Result.Status != "completed") {
		return errors.New("missing completed file receipt")
	}
	if action == "file-put" && record.Status == "completed" {
		r := record.Result
		if len(r.Data) != 0 || r.Size != len(bytes) || r.ContentSHA256 != guestfile.ContentHash(bytes) {
			return errors.New("upload receipt does not match supplied bytes")
		}
	}
	if *output != "" && record.Status == "completed" {
		r := record.Result
		if r == nil || r.Status != "completed" || r.Size != len(r.Data) || r.ContentSHA256 != guestfile.ContentHash(r.Data) {
			return errors.New("download content hash or size mismatch")
		}
		if err = writeDownload(*output, r.Data); err != nil {
			return err
		}
	}
	// Never print file bytes, including base64, even for result inspection.
	if record.Result != nil {
		record.Result.Data = nil
	}
	if err = json.NewEncoder(out).Encode(record); err != nil {
		return err
	}
	if record.Status != "completed" {
		return errors.New("file operation did not complete; inspect metadata and reuse its request identity")
	}
	return nil
}
