//go:build integration

package nodeteardown

import (
	"encoding/json"
	"io"
	"strings"
	"testing"
)

type jointWorkerFrames struct {
	*json.Decoder
	source *io.LimitedReader
}

func readJointWorkerFrames(r io.Reader) jointWorkerFrames {
	// Reserve one byte to distinguish an exact-size stream from truncation.
	source := &io.LimitedReader{R: r, N: (1 << 20) + 1}
	decoder := json.NewDecoder(source)
	decoder.DisallowUnknownFields()
	return jointWorkerFrames{decoder, source}
}

func (f jointWorkerFrames) complete() bool {
	var extra json.RawMessage
	return f.Decode(&extra) == io.EOF && f.source.N > 0
}

func TestJointWorkerFrames(t *testing.T) {
	exact := "{}" + strings.Repeat(" ", (1<<20)-2)
	for _, tc := range []struct {
		name, input string
		ok          bool
	}{
		{"short", "{}\n", true},
		{"exact", exact, true},
		{"extra", "{}{}", false},
		{"malformed", "{}{", false},
		{"excess_space", exact + " ", false},
		{"hidden_frame", exact + "{}", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			frames := readJointWorkerFrames(strings.NewReader(tc.input))
			var first struct{}
			if err := frames.Decode(&first); err != nil {
				t.Fatal(err)
			}
			if frames.complete() != tc.ok {
				t.Fatal("unexpected completion status")
			}
		})
	}
}
