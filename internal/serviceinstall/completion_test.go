package serviceinstall

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCompletionPublication(t *testing.T) {
	dir := t.TempDir()
	checked := Result{Status: "SplitServicesRunning", PlanDigest: fixturePlan().Digest, JournalPath: dir, Node: ServiceState{MainPID: 31}, Helper: ServiceState{MainPID: 32}}
	done := completion{Version: 1, PlanDigest: checked.PlanDigest}
	publish := func() (Result, error) {
		b, err := json.Marshal(done)
		if err != nil {
			t.Fatal(err)
		}
		return completionResult(checked, done, exclusive(filepath.Join(dir, "complete.json"), b, 0600))
	}
	got, err := publish()
	if err != nil || got != checked {
		t.Fatalf("first publication: %+v %v", got, err)
	}
	done.PlanDigest = "replacement"
	want := checked
	want.Status = "Incomplete"
	for range 2 {
		got, err = publish()
		if !errors.Is(err, os.ErrExist) || got != want {
			t.Fatalf("occupied journal: %+v %v", got, err)
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, "complete.json"))
	var saved completion
	if err != nil || json.Unmarshal(raw, &saved) != nil || saved.PlanDigest != checked.PlanDigest {
		t.Fatal("original completion changed", err)
	}
}
