package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/userclient"
	"golang.org/x/sys/unix"
)

func userRebootCommand(args []string, out io.Writer) error {
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	f.SetOutput(io.Discard)
	origin := f.String("origin", "", "HTTPS control plane origin")
	home, _ := os.UserHomeDir()
	state := f.String("state-dir", filepath.Join(home, ".shapebox"), "private user state")
	ca := f.String("ca-file", "", "pinned CA")
	project := f.String("project", "", "project ID")
	machine := f.String("machine", "", "machine ID")
	operation := f.String("operation", "", "reboot collection operation ID")
	// Parse this read before registering any mutation or repair flags.
	if args[0] == "reboot-collect-status" {
		if f.Parse(args[1:]) != nil || f.NArg() != 0 || *project == "" || *machine == "" || *operation == "" {
			return errors.New("reboot-collect-status requires --project, --machine and --operation with connection flags only")
		}
		c, err := userclient.Open(userclient.Config{Origin: *origin, StateDirectory: *state, CAFile: *ca})
		if err != nil {
			return err
		}
		defer c.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		defer cancel()
		status, err := c.RebootCollectionStatus(ctx, *project, *machine, *operation)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(status)
	}
	name := f.String("request", "", "durable request identity")
	input := f.String("input", "", "protected registration envelope and graph JSON")
	pin := f.String("input-sha256", "", "exact input SHA256")
	registration := f.String("registration", "", "confirmed registration ID")
	ack := f.Bool("acknowledge-process-loss", false, "explicitly acknowledge lost RAM/process state")
	storage := f.Bool("acknowledge-storage-loss", false, "explicitly acknowledge permanent deletion of the retired machine's disks and checkpoints")
	generation := f.Int("generation", 0, "explicit next repair generation")
	if f.Parse(args[1:]) != nil || f.NArg() != 0 || *name == "" {
		return errors.New("invalid recovery arguments")
	}
	c, e := userclient.Open(userclient.Config{Origin: *origin, StateDirectory: *state, CAFile: *ca})
	if e != nil {
		return e
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	var result json.RawMessage
	if args[0] == "recovery-root-register" {
		raw, e := readRebootRegistrationInput(*input, *pin)
		if e != nil {
			return e
		}
		var in machines.RebootRegistration
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		if d.Decode(&in) != nil || d.Decode(&struct{}{}) != io.EOF {
			return errors.New("invalid registration input")
		}
		result, e = c.RegisterRebootRoot(ctx, *name, in)
		if e != nil {
			return e
		}
	} else if args[0] == "reboot-collect" {
		result, e = c.CollectRebootMachine(ctx, *name, *project, *machine, *registration, *storage)
		if e != nil {
			return e
		}
	} else if args[0] == "reboot-collect-repair" {
		result, e = c.RepairRebootCollection(ctx, *name, *operation, *generation)
		if e != nil {
			return e
		}
	} else {
		result, e = c.RetireRebootMachine(ctx, *name, *project, *machine, *registration, *ack)
		if e != nil {
			return e
		}
	}
	return json.NewEncoder(out).Encode(result)
}
func readRebootRegistrationInput(path, pin string) ([]byte, error) {
	if len(pin) != 64 {
		return nil, errors.New("input pin required")
	}
	dir, name, e := fileParent(path)
	if e != nil {
		return nil, e
	}
	defer unix.Close(dir)
	fd, e := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), "recovery registration")
	defer f.Close()
	var before, after unix.Stat_t
	if unix.Fstat(fd, &before) != nil || before.Mode&unix.S_IFMT != unix.S_IFREG || before.Mode&07777 != 0600 || before.Uid != uint32(os.Geteuid()) || before.Nlink != 1 || before.Size < 1 || before.Size > 2*hostruntime.MaxRebootContractBytes {
		return nil, errors.New("unsafe registration file")
	}
	raw, e := io.ReadAll(io.LimitReader(f, 2*hostruntime.MaxRebootContractBytes+1))
	if e != nil || unix.Fstat(fd, &after) != nil {
		return nil, errors.New("registration read failed")
	}
	before.Atim = after.Atim
	if before != after || len(raw) > 2*hostruntime.MaxRebootContractBytes {
		return nil, errors.New("registration changed")
	}
	hash := sha256.Sum256(raw)
	if hex.EncodeToString(hash[:]) != pin {
		return nil, errors.New("registration pin mismatch")
	}
	return raw, nil
}
