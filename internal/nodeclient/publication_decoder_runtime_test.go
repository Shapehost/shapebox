package nodeclient_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/decoderobserver"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/localhelper"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/snapshotexport"
)

type decoderRuntimeFrames struct {
	decoderFrames
	closes int
}

func (f *decoderRuntimeFrames) Close() error {
	f.closes++
	return nil
}

type decoderRuntimeWriter struct {
	plain, observed int
	ack             localhelper.RuntimePublicationRestoreWriteAck
	n               int
	err             error
}

func (w *decoderRuntimeWriter) WriteAt(p []byte, _ int64) (int, error) {
	w.plain++
	return len(p), nil
}

func (w *decoderRuntimeWriter) WriteAtWithAck(_ []byte, _ int64) (int, localhelper.RuntimePublicationRestoreWriteAck, error) {
	w.observed++
	return w.n, w.ack, w.err
}

func TestDecoderRuntime(t *testing.T) {
	evidence, digest, size, sum := nodeclient.DecoderEvidenceFixture(t, false, nil, func(map[string]any, machines.Command, string, any) error { return nil }, nil)
	cmd := evidence["command"].(machines.Command)
	manifest := evidence["manifest"].([]byte)
	begin := evidence["begin"].(hostruntime.PublicationImportStatus)
	seal := evidence["seal"].(hostruntime.PublicationImportStatus)
	payload := bytes.Repeat([]byte("root"), 1024)
	ack := localhelper.RuntimePublicationRestoreWriteAck{CommandSHA256: digest, Role: "root", Bytes: size, SHA256: sum}
	for _, mode := range []string{"success", "wrong_reply", "wrong_seal", "short_write", "missing_ack", "helper_error", "reconciliation_error"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			out := new(decoderRuntimeFrames)
			replies := ""
			for _, boundary := range []string{"ready", "begin", "write", "seal"} {
				reply := digest
				if (mode == "wrong_reply" && boundary == "write") || (mode == "wrong_seal" && boundary == "seal") {
					reply = strings.Repeat("0", 64)
				}
				replies += boundary + " " + reply + "\n"
			}
			session, err := decoderobserver.Open(decoderReplies{strings.NewReader(replies)}, out, time.Now().Add(time.Minute), cmd, manifest, "root", 0)
			if err != nil {
				t.Fatal(err)
			}
			root := &decoderRuntimeWriter{n: len(payload), ack: ack}
			data := new(decoderRuntimeWriter)
			switch mode {
			case "short_write":
				root.n--
			case "helper_error":
				root.n, root.err = 1, errors.New("fixture helper failure")
			}
			base := nodeclient.PublicationRestoreRuntime{
				Lookup: func(context.Context, string, machines.Command) (hostruntime.PublicationImportStatus, bool, error) {
					return hostruntime.PublicationImportStatus{}, false, nil
				},
				Begin: func(context.Context, string, machines.Command, executiongrant.Grant) (hostruntime.PublicationImportStatus, error) {
					return begin, nil
				},
				Writer: func(_ context.Context, _ string, _ machines.Command, role string, _ func(context.Context) (executiongrant.Grant, error)) (io.WriterAt, error) {
					if role == "data" {
						return data, nil
					}
					if mode == "missing_ack" {
						return struct{ io.WriterAt }{root}, nil
					}
					return root, nil
				},
				Seal: func(context.Context, string, machines.Command, executiongrant.Grant) (hostruntime.PublicationImportStatus, error) {
					return seal, nil
				},
			}
			observed, finish, err := session.Wrap(base)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := session.Wrap(base); err == nil {
				t.Fatal("session wrapped twice")
			}
			write := func(command machines.Command, role string, p []byte, offset int64) (int, error) {
				t.Helper()
				writer, err := observed.Writer(ctx, "socket", command, role, nil)
				if err != nil {
					t.Fatal(err)
				}
				return writer.WriteAt(p, offset)
			}
			grant := executiongrant.Grant{}
			if mode == "success" {
				// Even a reply matching the pinned receipt must be ignored
				// when the request was for a different command.
				other := cmd
				other.AssignmentID = strings.Repeat("a", 32)
				if !other.Valid() || other.SHA256() == digest {
					t.Fatal("invalid alternate command")
				}
				if _, err := observed.Begin(ctx, "socket", other, grant); err != nil {
					t.Fatal(err)
				}
				if n, err := write(other, "root", payload, 0); err != nil || n != len(payload) || root.plain != 1 || root.observed != 0 {
					t.Fatal("unrelated writer intercepted", n, err)
				}
				if _, err := observed.Seal(ctx, "socket", other, grant); err != nil || out.Len() != 0 {
					t.Fatal("unrelated command emitted a receipt", err)
				}
				root.plain = 0
			}
			if got, err := observed.Begin(ctx, "socket", cmd, grant); err != nil || got.State != "receiving" || !got.ValidFor(begin.Spec) {
				t.Fatal("begin changed", err)
			}
			if mode == "success" {
				if n, err := write(cmd, "root", payload, snapshotexport.ChunkBytes); err != nil || n != len(payload) || root.plain != 1 || root.observed != 0 {
					t.Fatal("unselected offset intercepted", n, err)
				}
				root.plain = 0
			}
			n, err := write(cmd, "root", payload, 0)
			if n != root.n || err != root.err {
				t.Fatal("helper write result changed", n, err)
			}
			if mode == "missing_ack" {
				if root.plain != 1 || root.observed != 0 {
					t.Fatal("plain writer skipped")
				}
			} else if root.plain != 0 || root.observed != 1 {
				t.Fatal("selected write repeated or bypassed")
			}
			var passErr error
			if mode != "short_write" && mode != "helper_error" {
				if n, err := write(cmd, "data", []byte("data"), 0); err != nil || n != 4 || data.plain != 1 || data.observed != 0 {
					t.Fatal("unselected disk intercepted", n, err)
				}
				if got, err := observed.Seal(ctx, "socket", cmd, grant); err != nil || got.State != "prepared" || !got.ValidFor(seal.Spec) {
					t.Fatal("seal changed", err)
				}
				if mode == "reconciliation_error" {
					passErr = errors.New("fixture journal failure")
				}
			}
			wantFrames := 1
			switch mode {
			case "wrong_reply":
				wantFrames = 2
			case "success", "reconciliation_error", "wrong_seal":
				wantFrames = 3
			}
			if out.closes != 0 || bytes.Count(out.Bytes(), []byte("\n")) != wantFrames {
				t.Fatal("unexpected frames or early close")
			}
			if err := finish(passErr); (err == nil) != (mode == "success") || out.closes != 1 {
				t.Fatal("unexpected observation result", err, out.closes)
			}
			// A journal failure after Seal must invalidate the transcript
			// even if the renamed record is already visible to the reader.
			if bytes.HasSuffix(out.Bytes(), []byte("\n\n")) != (mode == "reconciliation_error" || mode == "wrong_seal") {
				t.Fatal("unexpected transcript termination")
			}
			if finish(nil) == nil || out.closes != 1 {
				t.Fatal("sender closed twice")
			}
		})
	}
}
