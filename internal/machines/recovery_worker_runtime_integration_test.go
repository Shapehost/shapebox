//go:build integration && (darwin || linux)

package machines_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/snapshotexport"
)

type recoveredWriter func([]byte, int64) (int, error)

func (w recoveredWriter) WriteAt(p []byte, off int64) (int, error) {
	return w(p, off)
}

// recoveredRuntime stands in for the helper across two sequential worker runs.
// The caller owns the scratch descriptors. Check the stored bytes independently
// of the reconstruction engine's in-memory digest before issuing a receipt.
func recoveredRuntime(t *testing.T, cmd machines.Command, publicKey string, disks [2]*os.File) (nodeclient.PublicationRestoreRuntime, func()) {
	t.Helper()
	spec, err := cmd.PublicationRestoreSpec()
	if err != nil {
		t.Fatal(err)
	}
	source := spec.Source.SourceSpec()
	want := [2]snapshotexport.DiskSpec{source.Root, source.Data}
	hash := spec.Restore.CommandSHA256
	matches := func(c machines.Command) bool {
		return c.Valid() && c.SHA256() == hash
	}
	verify := func(ctx context.Context, grant executiongrant.Grant, scope string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return executiongrant.VerifyPublicationRestoreFor(publicKey, grant, scope, hash, cmd.NodeID, cmd.NodeGeneration, cmd.OperationID, time.Now().UTC())
	}
	var lookups, begins, seals int
	var writers [2]int
	var writes [2]int64
	var status hostruntime.PublicationImportStatus
	runtime := nodeclient.PublicationRestoreRuntime{
		Lookup: func(ctx context.Context, _ string, c machines.Command) (hostruntime.PublicationImportStatus, bool, error) {
			lookups++
			if lookups != 1 || begins != 0 || !matches(c) {
				return status, false, errors.New("unexpected recovery lookup")
			}
			return status, false, ctx.Err()
		},
		Begin: func(ctx context.Context, _ string, c machines.Command, grant executiongrant.Grant) (hostruntime.PublicationImportStatus, error) {
			begins++
			if begins != 1 || lookups != 1 || !matches(c) {
				return status, errors.New("unexpected recovery begin")
			}
			if err := verify(ctx, grant, executiongrant.PublicationRestoreBeginScope); err != nil {
				return status, err
			}
			status = hostruntime.PublicationImportStatus{Version: 1, Spec: spec, CommandSHA256: hash, State: "receiving"}
			return status, nil
		},
		Writer: func(ctx context.Context, _ string, c machines.Command, role string, refresh func(context.Context) (executiongrant.Grant, error)) (io.WriterAt, error) {
			i := 0
			if role == "data" {
				i = 1
			} else if role != "root" {
				return nil, errors.New("unexpected recovery disk")
			}
			writers[i]++
			if writers[i] != 1 || status.State != "receiving" || !matches(c) || refresh == nil {
				return nil, errors.New("unexpected recovery writer")
			}
			return recoveredWriter(func(p []byte, off int64) (int, error) {
				expected := writes[i] * snapshotexport.ChunkBytes
				writes[i]++
				if status.State != "receiving" || off != expected || off >= want[i].Bytes || int64(len(p)) != min(snapshotexport.ChunkBytes, want[i].Bytes-off) {
					return 0, errors.New("unexpected recovery extent")
				}
				grant, err := refresh(ctx)
				if err != nil {
					return 0, err
				}
				if err := verify(ctx, grant, executiongrant.PublicationRestoreWriteScope); err != nil {
					return 0, err
				}
				return disks[i].WriteAt(p, off)
			}), nil
		},
		Seal: func(ctx context.Context, _ string, c machines.Command, grant executiongrant.Grant) (hostruntime.PublicationImportStatus, error) {
			seals++
			if seals != 1 || status.State != "receiving" || !matches(c) {
				return status, errors.New("unexpected recovery seal")
			}
			if err := verify(ctx, grant, executiongrant.PublicationRestoreSealScope); err != nil {
				return status, err
			}
			for i, disk := range disks {
				if err := disk.Sync(); err != nil {
					return status, err
				}
				info, err := disk.Stat()
				if err != nil {
					return status, err
				}
				if !info.Mode().IsRegular() || info.Size() != want[i].Bytes || writes[i] != (want[i].Bytes-1)/snapshotexport.ChunkBytes+1 {
					return status, errors.New("incomplete recovery disk")
				}
				h := sha256.New()
				n, err := io.Copy(h, io.NewSectionReader(disk, 0, info.Size()))
				if err != nil {
					return status, err
				}
				if n != info.Size() || hex.EncodeToString(h.Sum(nil)) != want[i].SHA256 {
					return status, errors.New("recovery disk digest differs")
				}
			}
			if err := verify(ctx, grant, executiongrant.PublicationRestoreSealScope); err != nil {
				return status, err
			}
			status.State = "prepared"
			return status, nil
		},
		Abort: func(context.Context, string, machines.Command, hostruntime.PublicationImportAbort, executiongrant.Grant) (hostruntime.PublicationImportAbortReceipt, error) {
			t.Error("unexpected recovery abort")
			return hostruntime.PublicationImportAbortReceipt{}, errors.New("unexpected abort")
		},
		AbortLookup: func(context.Context, string, machines.Command, hostruntime.PublicationImportAbort) (hostruntime.PublicationImportAbortReceipt, bool, error) {
			t.Error("unexpected recovery abort lookup")
			return hostruntime.PublicationImportAbortReceipt{}, false, errors.New("unexpected abort lookup")
		},
	}
	return runtime, func() {
		t.Helper()
		if lookups != 1 || begins != 1 || seals != 1 || status.State != "prepared" || !status.ValidFor(spec) {
			t.Fatalf("recovery lookup=%d begin=%d seal=%d state=%q", lookups, begins, seals, status.State)
		}
		for i, disk := range want {
			if writers[i] != 1 || writes[i] != (disk.Bytes-1)/snapshotexport.ChunkBytes+1 {
				t.Fatalf("recovery disk %d writers=%d writes=%d bytes=%d", i, writers[i], writes[i], disk.Bytes)
			}
		}
	}
}
