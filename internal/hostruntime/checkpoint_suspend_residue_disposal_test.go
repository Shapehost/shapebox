package hostruntime

import (
	"strings"
	"testing"
)

// The settled shapes of one suspend's journal names (CKP-105 S3 and S5b):
// exactly the abort triple, or the disposal triple with or without the abort
// intent a helper crash left. Every other set is unsettled.
func TestSettledSuspendShapes(t *testing.T) {
	set := func(suffixes ...string) map[string]bool {
		out := map[string]bool{}
		for _, s := range suffixes {
			out[s] = true
		}
		return out
	}
	for name, c := range map[string]struct {
		set  map[string]bool
		want string
	}{
		"aborted":                       {set(suspendIntentSuffix, suspendAbortIntentSuffix, suspendAbortReceiptSuffix), settledSuspendAborted},
		"failed":                        {set(suspendIntentSuffix, suspendDisposeIntentSuffix, suspendFailedSuffix), settledSuspendFailed},
		"failed after an abort crash":   {set(suspendIntentSuffix, suspendAbortIntentSuffix, suspendDisposeIntentSuffix, suspendFailedSuffix), settledSuspendFailed},
		"intent alone":                  {set(suspendIntentSuffix), ""},
		"disposal without receipt":      {set(suspendIntentSuffix, suspendDisposeIntentSuffix), ""},
		"receipt without disposal":      {set(suspendIntentSuffix, suspendFailedSuffix), ""},
		"failed without intent":         {set(suspendDisposeIntentSuffix, suspendFailedSuffix), ""},
		"abort without receipt":         {set(suspendIntentSuffix, suspendAbortIntentSuffix), ""},
		"both receipts":                 {set(suspendIntentSuffix, suspendAbortIntentSuffix, suspendAbortReceiptSuffix, suspendDisposeIntentSuffix, suspendFailedSuffix), ""},
		"abort receipt beside disposal": {set(suspendIntentSuffix, suspendAbortReceiptSuffix, suspendDisposeIntentSuffix, suspendFailedSuffix), ""},
	} {
		if got := settledSuspendShape(c.set); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	id := strings.Repeat("ab", 16)
	if sets, ok := settledSuspendNameSets([]string{id + suspendIntentSuffix, id + suspendDisposeIntentSuffix, id + suspendFailedSuffix}); !ok || len(sets[id]) != 3 {
		t.Fatal("name sets", sets, ok)
	}
	for _, foreign := range []string{id + ".suspended.json", "x" + suspendFailedSuffix, id + suspendFailedSuffix + ".tmp", strings.ToUpper(id) + suspendFailedSuffix} {
		if _, ok := settledSuspendNameSets([]string{id + suspendIntentSuffix, foreign}); ok {
			t.Error("foreign name accepted:", foreign)
		}
	}
}
