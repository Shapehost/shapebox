// lab-network-io is a bounded, explicitly owned guest-side workload. Its sequence
// exists only in this process; existing ledgers refuse process restart.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/shapehost/shapebox/internal/labnetwork"
	"golang.org/x/sys/unix"
)

func main() {
	var c labnetwork.ClientConfig
	var progressPath string
	flag.StringVar(&c.Endpoint, "endpoint", "", "explicit witness origin: HTTP80 or HTTPS443")
	flag.StringVar(&c.CredentialFile, "credential-file", "", "root-private shared HMAC credential file")
	flag.StringVar(&c.CAFile, "ca-file", "", "optional trusted TLS CA PEM; certificate verification remains enabled")
	flag.StringVar(&c.RunID, "run-id", "", "fresh 32-character lowercase hexadecimal run identity")
	flag.StringVar(&c.RootLedger, "root-ledger", "", "new absolute acknowledgment ledger path on guest root filesystem")
	flag.StringVar(&c.DataLedger, "data-ledger", "", "new absolute acknowledgment ledger path on different data filesystem")
	flag.StringVar(&progressPath, "progress-file", "", "new absolute bounded progress JSON file")
	flag.Uint64Var(&c.MaxRequests, "requests", labnetwork.MaxSequenceLimit, "maximum acknowledged exchanges (1..200000)")
	flag.IntVar(&c.PayloadBytes, "payload-bytes", 32768, "deterministic payload bytes per exchange (1..65536)")
	flag.DurationVar(&c.Interval, "interval", 250*time.Millisecond, "minimum interval between acknowledged exchanges")
	flag.DurationVar(&c.RequestTimeout, "request-timeout", 10*time.Second, "single HTTP attempt timeout")
	flag.DurationVar(&c.RetryWindow, "retry-window", 2*time.Minute, "maximum exact-request reconnect window")
	flag.DurationVar(&c.MaxDuration, "timeout", 12*time.Hour, "maximum total process workload duration")
	flag.BoolVar(&c.LocalContractOnly, "local-contract-only", false, "permit ONLY loopback endpoints for local contract tests; not public network evidence")
	flag.Parse()
	if flag.NArg() != 0 {
		fail("configuration")
	}
	writeProgress, closeProgress, err := progressWriter(progressPath)
	if err != nil {
		fail("progress_file_identity")
	}
	defer closeProgress()
	c.OnProgress = writeProgress
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	progress, err := labnetwork.RunClient(ctx, c)
	if err != nil {
		fmt.Fprintln(os.Stderr, "network fixture failed:", labnetwork.ClientErrorCode(err))
		_ = json.NewEncoder(os.Stdout).Encode(progress)
		os.Exit(1)
	}
	if json.NewEncoder(os.Stdout).Encode(progress) != nil {
		fail("output")
	}
}
func fail(code string) { fmt.Fprintln(os.Stderr, "network fixture failed:", code); os.Exit(1) }

func progressWriter(path string) (func(labnetwork.ClientProgress) error, func(), error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, nil, labnetwork.ErrClientIdentity
	}
	parent := filepath.Dir(path)
	dir, err := os.Open(parent)
	if err != nil {
		return nil, nil, labnetwork.ErrClientIdentity
	}
	var ds unix.Stat_t
	if err = unix.Fstat(int(dir.Fd()), &ds); err != nil || ds.Mode&unix.S_IFMT != unix.S_IFDIR || ds.Uid != uint32(os.Geteuid()) || ds.Mode&0022 != 0 {
		dir.Close()
		return nil, nil, labnetwork.ErrClientIdentity
	}
	fd, err := unix.Open(path, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		dir.Close()
		return nil, nil, labnetwork.ErrClientIdentity
	}
	initial := os.NewFile(uintptr(fd), path)
	var owned unix.Stat_t
	if err = unix.Fstat(fd, &owned); err != nil {
		initial.Close()
		dir.Close()
		return nil, nil, labnetwork.ErrClientIdentity
	}
	initial.Close()
	if err = dir.Sync(); err != nil {
		dir.Close()
		return nil, nil, labnetwork.ErrClientIdentity
	}
	write := func(p labnetwork.ClientProgress) error {
		raw, err := json.Marshal(p)
		if err != nil || len(raw) > 192<<10 {
			return labnetwork.ErrClientLedger
		}
		raw = append(raw, '\n')
		var current unix.Stat_t
		if err = unix.Lstat(path, &current); err != nil || current.Dev != owned.Dev || current.Ino != owned.Ino || current.Nlink != 1 || current.Mode&unix.S_IFMT != unix.S_IFREG || current.Mode&0777 != 0600 || current.Uid != uint32(os.Geteuid()) {
			return labnetwork.ErrClientIdentity
		}
		file, err := os.CreateTemp(parent, ".network-progress-")
		if err != nil {
			return labnetwork.ErrClientLedger
		}
		name := file.Name()
		defer os.Remove(name)
		if _, err = file.Write(raw); err == nil {
			err = file.Sync()
		}
		if err == nil {
			err = unix.Fstat(int(file.Fd()), &owned)
		}
		closeErr := file.Close()
		if err != nil || closeErr != nil {
			return labnetwork.ErrClientLedger
		}
		if err = os.Rename(name, path); err != nil {
			return labnetwork.ErrClientLedger
		}
		return dir.Sync()
	}
	return write, func() { dir.Close() }, nil
}
