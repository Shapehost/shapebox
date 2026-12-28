package nodeclient_test

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/decoderobserver"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/localhelper"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/nodeclient"
)

type decoderReplies struct{ *strings.Reader }

func (decoderReplies) SetReadDeadline(time.Time) error { return nil }

type decoderFrames struct{ bytes.Buffer }

func (*decoderFrames) SetWriteDeadline(time.Time) error { return nil }
func (*decoderFrames) Close() error                     { return nil }

func TestDecoderSessionPinsAndOrdering(t *testing.T) {
	evidence, digest, size, sum := nodeclient.DecoderEvidenceFixture(t, false, nil, func(map[string]any, machines.Command, string, any) error { return nil }, nil)
	command := evidence["command"].(machines.Command)
	manifest := evidence["manifest"].([]byte)
	begin := evidence["begin"].(hostruntime.PublicationImportStatus)
	seal := evidence["seal"].(hostruntime.PublicationImportStatus)
	ack := localhelper.RuntimePublicationRestoreWriteAck{CommandSHA256: digest, Role: "root", Bytes: size, SHA256: sum}
	replies := ""
	for _, boundary := range []string{"ready", "begin", "write", "seal"} {
		replies += boundary + " " + digest + "\n"
	}
	open := func(out *decoderFrames, raw []byte, role string, index int64) (*decoderobserver.Session, error) {
		return decoderobserver.Open(decoderReplies{strings.NewReader(replies)}, out, time.Now().Add(time.Minute), command, raw, role, index)
	}
	for _, tc := range []struct {
		name, role string
		index      int64
		raw        []byte
	}{
		{"raw", "data", 0, manifest}, {"range", "root", 1, manifest}, {"negative", "root", -1, manifest}, {"changed", "root", 0, append(bytes.Clone(manifest), ' ')},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := new(decoderFrames)
			if _, err := open(out, tc.raw, tc.role, tc.index); err == nil || out.Len() != 0 {
				t.Fatal("invalid observation accepted")
			}
		})
	}
	for _, mode := range []string{"early", "repeat", "wrong_status", "wrong_digest", "wrong_length", "complete"} {
		t.Run(mode, func(t *testing.T) {
			out := new(decoderFrames)
			session, err := open(out, manifest, "root", 0)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "early" || mode == "wrong_status" {
				if mode == "early" {
					err = session.Write(ack)
				} else {
					err = session.Begin(seal)
				}
				if err == nil || session.Begin(begin) == nil || out.Len() != 0 {
					t.Fatal("bad first receipt did not end session")
				}
				return
			}
			if err := session.Begin(begin); err != nil {
				t.Fatal(err)
			}
			before := out.Len()
			bad := ack
			switch mode {
			case "repeat":
				err = session.Begin(begin)
			case "wrong_digest":
				bad.SHA256 = strings.Repeat("0", 64)
				err = session.Write(bad)
			case "wrong_length":
				bad.Bytes--
				err = session.Write(bad)
			case "complete":
				if session.Write(ack) != nil || session.Seal(seal) != nil || session.Seal(seal) == nil || bytes.Count(out.Bytes(), []byte("\n")) != 3 {
					t.Fatal("unexpected session completion")
				}
				return
			}
			if err == nil || session.Write(ack) == nil || session.Seal(seal) == nil || out.Len() != before {
				t.Fatal("failed session sent further frames")
			}
		})
	}
	t.Run("caller_mutation", func(t *testing.T) {
		selector := *command.PublicationRestore.PublicationFormat
		source := *command.PublicationRestore
		source.PublicationFormat = &selector
		command.PublicationRestore = &source
		out := new(decoderFrames)
		session, err := open(out, manifest, "root", 0)
		if err != nil {
			t.Fatal(err)
		}
		selector.Version = 0
		if err := session.Begin(begin); err != nil {
			t.Fatal("caller changed pinned specification", err)
		}
	})
}
