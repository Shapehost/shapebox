//go:build integration

package nodeteardown

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/teardownproof/jointtest"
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

// Body is raw JSON. Require the exact encoding used by the child even when
// the initial completion contains only zero values.
func jointWorkerCompletion(body []byte, resumed bool, certificate [32]byte) (jointtest.CommandRequest, bool) {
	var zero, done jointtest.CommandRequest
	if json.Unmarshal(body, &done) != nil {
		return zero, false
	}
	canonical, err := json.Marshal(done)
	if err != nil || !bytes.Equal(body, canonical) {
		return zero, false
	}
	if !resumed {
		return zero, done == zero
	}
	if done.Action != "done" || done.Certificate != certificate || done.OperationID == "" || done.CommandSHA256 == "" {
		return zero, false
	}
	return done, true
}

func TestJointWorkerCompletion(t *testing.T) {
	var zero jointtest.CommandRequest
	cert := [32]byte{1}
	done := jointtest.CommandRequest{Action: "done", Certificate: cert, OperationID: strings.Repeat("a", 32), CommandSHA256: strings.Repeat("b", 64)}
	encode := func(request jointtest.CommandRequest) string {
		b, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	first, last := encode(zero), encode(done)
	wrong, missing, empty, changed := done, done, done, done
	wrong.Certificate[0]++
	missing.OperationID = ""
	empty.CommandSHA256 = ""
	changed.Action = "ack"
	for _, tc := range []struct {
		name, body     string
		resumed, valid bool
	}{
		{"initial", first, false, true},
		{"resumed", last, true, true},
		{"null", "null", false, false},
		{"empty", "{}", false, false},
		{"unknown", `{"unexpected":1}`, false, false},
		{"malformed", "{", false, false},
		{"duplicate", `{"Action":"done",` + last[1:], true, false},
		{"short_certificate", strings.Replace(first, strings.Repeat("0,", 31)+"0", "0", 1), false, false},
		{"early", last, false, false},
		{"late", first, true, false},
		{"certificate", encode(wrong), true, false},
		{"operation", encode(missing), true, false},
		{"digest", encode(empty), true, false},
		{"action", encode(changed), true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := jointWorkerCompletion([]byte(tc.body), tc.resumed, cert)
			want := zero
			if tc.valid && tc.resumed {
				want = done
			}
			if ok != tc.valid || got != want {
				t.Fatal("unexpected service worker completion")
			}
		})
	}
}
