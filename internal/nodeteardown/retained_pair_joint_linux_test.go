//go:build integration

package nodeteardown

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/shapehost/shapebox/internal/teardownproof"
	"github.com/shapehost/shapebox/internal/teardownproof/jointtest"
)

// The SQL parent prepares both disclosures before the locked reviews.
// Only the review exchange runs while the fixture holds DATA.
func TestTeardownRetainedPairChild(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_ISOLATED_TEARDOWN") != "1" {
		t.Skip("requires isolated joint fixture")
	}
	requireRoot(t)
	scanner := bufio.NewScanner(os.Stdin)
	send := func(t *testing.T, v any) {
		t.Helper()
		if _, err := fmt.Printf("%s%s\n", jointtest.Prefix, dvJSON(t, v)); err != nil {
			t.Fatal(err)
		}
	}
	receive := func(t *testing.T, v any) {
		t.Helper()
		if !scanner.Scan() || json.Unmarshal(scanner.Bytes(), v) != nil {
			t.Fatal("missing or malformed retained pair input", scanner.Err())
		}
	}
	answer := func(t *testing.T) bool {
		t.Helper()
		var accepted *bool
		receive(t, &accepted)
		if accepted == nil {
			t.Fatal("missing disclosure decision")
		}
		return *accepted
	}
	runRetainedPairLocked(t, &retainedPairHooks{
		node: func() string {
			var node string
			receive(t, &node)
			if node == "" {
				t.Fatal("missing reserved node ID")
			}
			return node
		},
		handoff: func(installation teardownproof.Installation) {
			send(t, installation)
			if !answer(t) {
				t.Fatal("SQL handoff failed")
			}
		},
		record: func(record teardownproof.RetainedRequest) {
			send(t, record)
		},
		review: func(t *testing.T, request teardownproof.RetainedRequest) bool {
			send(t, request)
			return answer(t)
		},
	})
}
