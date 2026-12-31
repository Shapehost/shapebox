package serviceinstall

import (
	"bytes"
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"time"

	"github.com/shapehost/shapebox/internal/fsidentity"
)

const nodeHealthLimit = uint64(180 * time.Second / time.Microsecond)

type nodeJournalWindow struct {
	bootID, invocation, cursor string
	pid                        int
	from, started, until       uint64
}

func (w nodeJournalWindow) valid() bool {
	return fsidentity.ValidUUID(w.bootID) && validNodeJournalCursor(w.cursor) &&
		upgradeID.MatchString(w.invocation) && w.invocation != "00000000000000000000000000000000" &&
		w.pid > 1 && w.pid < 1<<22 && w.from > 0 && w.started >= w.from &&
		w.until >= w.started && w.until-w.from < nodeHealthLimit
}

type nodeHealthReader struct {
	read  func(context.Context, string) ([]byte, error)
	clock func() (uint64, error)
}

// Capture under the installer lock immediately before starting the node.
// Only a cursor and a digest leave the journal reader. A delayed report
// must never manufacture a baseline after the process is already running.
type nodeHealthBaseline struct {
	bootID, plan, cursor, digest string
	from                         uint64
}

// The outer verifier checks journal field types. Hash a sorted projection
// because journalctl need not preserve object member order between calls.
func anchorDigest(raw []byte) string {
	line, _, ok := bytes.Cut(raw, []byte{'\n'})
	var fields map[string]string
	if !ok || len(line) > nodeJournalMaxLine || jsonv2.Unmarshal(line, &fields) != nil {
		return ""
	}
	b, err := json.Marshal(fields)
	if err != nil {
		return ""
	}
	return hash(b)
}

// Validate the complete original stream before decoding any row as a
// string map. Like anchorDigest, retain every field in sorted key order.
// Only the two live modern rollback readers use this encoding. Never
// transform stored evidence or reorder, combine or drop journal rows.
func (w nodeJournalWindow) verifiedModernJournal(raw []byte) (string, error) {
	if w.verify(raw) != nil {
		return "", ErrRecoveryRequired
	}
	var out bytes.Buffer
	for line := range bytes.SplitSeq(raw[:len(raw)-1], []byte{'\n'}) {
		var fields map[string]string
		if jsonv2.Unmarshal(line, &fields) != nil {
			return "", ErrRecoveryRequired
		}
		encoded, err := json.Marshal(fields)
		// Escaping can expand a valid input. Apply both byte limits again.
		if err != nil || len(encoded) > nodeJournalMaxLine || len(encoded)+1 > nodeJournalMaxBytes-out.Len() {
			return "", ErrRecoveryRequired
		}
		out.Write(encoded)
		out.WriteByte('\n')
	}
	return out.String(), nil
}

func (r nodeHealthReader) capture(ctx context.Context, bootID, plan string) (nodeHealthBaseline, error) {
	var zero nodeHealthBaseline
	if upgradeReviewExpired(ctx) || r.read == nil || r.clock == nil || !fsidentity.ValidUUID(bootID) || !validHash(plan) {
		return zero, ErrRecoveryRequired
	}
	raw, err := r.read(ctx, "")
	if err != nil || len(raw) > nodeJournalMaxLine+1 || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	raw = bytes.Clone(raw)
	from, err := r.clock()
	if err != nil || from == 0 || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	cursor, err := nodeJournalAnchor(raw, bootID, from)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	digest := anchorDigest(raw)
	if digest == "" {
		return zero, ErrRecoveryRequired
	}
	return nodeHealthBaseline{bootID, plan, cursor, digest, from}, nil
}

func (b nodeHealthBaseline) remaining(now uint64) time.Duration {
	if b.from == 0 || now < b.from || now-b.from >= nodeHealthLimit {
		return 0
	}
	return time.Duration(nodeHealthLimit-(now-b.from)) * time.Microsecond
}

func (r nodeHealthReader) check(ctx context.Context, b nodeHealthBaseline, w nodeJournalWindow) (uint64, error) {
	return r.checkWindow(ctx, b, w, nodeJournalWindow.verify)
}
func (r nodeHealthReader) checkWindow(ctx context.Context, b nodeHealthBaseline, w nodeJournalWindow, verify func(nodeJournalWindow, []byte) error) (uint64, error) {
	if verify == nil || upgradeReviewExpired(ctx) || r.read == nil || r.clock == nil || w.bootID != b.bootID || w.cursor != b.cursor || w.from != b.from || !w.valid() {
		return 0, ErrRecoveryRequired
	}
	raw, err := r.read(ctx, b.cursor)
	if err != nil || len(raw) > nodeJournalMaxBytes || upgradeReviewExpired(ctx) {
		return 0, ErrRecoveryRequired
	}
	raw = bytes.Clone(raw)
	end, err := r.clock()
	if err != nil || end < w.until || b.remaining(end) == 0 {
		return 0, ErrRecoveryRequired
	}
	w.until = end
	if verify(w, raw) != nil || anchorDigest(raw) != b.digest || upgradeReviewExpired(ctx) {
		return 0, ErrRecoveryRequired
	}
	return end, nil
}
