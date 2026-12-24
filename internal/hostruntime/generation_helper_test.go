package hostruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"testing/iotest"
)

func TestGenerationHelperDigest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "executable")
	data := bytes.Repeat([]byte{42}, 128<<10)
	metrics := &GenerationMetrics{}
	check := func(limit int64, want string, count uint64) {
		t.Helper()
		before := metrics.Snapshot()
		var digest string
		_, err := metrics.Measure(t.Context(), "export", func(ctx context.Context) (GenerationObservation, error) {
			var e error
			digest, e = generationHelperDigest(ctx, path, limit)
			return GenerationObservation{}, e
		})
		if (err != nil) != (want == "") || digest != want {
			t.Fatal("unexpected helper digest or validation result", err)
		}
		after := metrics.Snapshot()
		a, b := before.Artifacts[1][6], after.Artifacts[1][6]
		outcome := metricOutcome(err)
		if b.Count != a.Count+1 || b.Bytes != a.Bytes+count || b.Outcomes[outcome] != a.Outcomes[outcome]+1 ||
			after.Operations[1].Count != before.Operations[1].Count+1 || after.Active != 0 {
			t.Fatal("missing or duplicate helper measurement")
		}
	}
	check(8, "", 0)
	for i := range 2 {
		data[0] = byte(i)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		check(int64(len(data)), hex.EncodeToString(sum[:]), uint64(len(data)))
		check(64<<10, "", (64<<10)+1)
	}
}

func TestGenerationHelperReadFailure(t *testing.T) {
	failure := errors.New("incomplete input")
	r := io.MultiReader(bytes.NewReader([]byte("partial")), iotest.ErrReader(failure))
	if digest, n, err := hashGenerationHelper(t.Context(), r, 100); err != failure || n != 7 || digest != "" {
		t.Fatal("partial input must count without producing a digest", n, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r = io.MultiReader(bytes.NewReader([]byte("partial")), helperCancelAtEOF{cancel})
	if digest, n, err := hashGenerationHelper(ctx, r, 100); err != context.Canceled || n != 7 || digest != "" {
		t.Fatal("canceled input yielded a digest or lost read bytes", n, err)
	}
}

type helperCancelAtEOF struct{ cancel context.CancelFunc }

func (r helperCancelAtEOF) Read([]byte) (int, error) {
	r.cancel()
	return 0, io.EOF
}
