package localhelper

import (
	"bytes"
	"log"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// A retention prune that did not complete is one JSON line in the service
// journal.
func TestLogQualificationRetentionIsOneJSONLine(t *testing.T) {
	var logs bytes.Buffer
	old, flags, prefix := log.Writer(), log.Flags(), log.Prefix()
	log.SetOutput(&logs)
	log.SetFlags(0)
	log.SetPrefix("")
	defer func() { log.SetOutput(old); log.SetFlags(flags); log.SetPrefix(prefix) }()
	logQualificationRetention(hostruntime.QualificationRetentionEvent{Version: 1, Event: "qualification_retention_incomplete", Prune: "history", Outcome: "busy", Class: "pool_lock", Incomplete: 3})
	want := `{"version":1,"event":"qualification_retention_incomplete","prune":"history","outcome":"busy","class":"pool_lock","consecutive_incomplete":3}` + "\n"
	if logs.String() != want {
		t.Fatalf("%q", logs.String())
	}
}
