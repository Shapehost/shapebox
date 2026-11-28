package hostruntime

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// checkpointResumeFence is the per-operation durable fence that both resume
// launches (the ordinary resume and the transition launch source fence)
// consult before they claim the checkpoint. Each of its records refuses the
// fenced operation on its own, whatever the entry is (a record, a directory or
// a dangling link: only absence is a proof), and fences no other operation.
//
// The ordinary resume also refuses an aborted operation from the checkpoint
// projection before it reaches this fence, so a refused resume alone does not
// show that the fence holds (SEC-15 part 4 mutant R08 removed the abort-intent
// check and every resume test still passed). This test binds the fence itself.
func TestCheckpointResumeFenceRefusesEveryDurableFenceOfItsOperation(t *testing.T) {
	id, other := strings.Repeat("7", 32), strings.Repeat("8", 32)
	fresh := func(t *testing.T) string {
		t.Helper()
		dir := filepath.Join(t.TempDir(), "persistent-checkpoints")
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	if err := checkpointResumeFence(fresh(t), id); err != nil {
		t.Fatal("empty journal fenced the operation", err)
	}
	if err := checkpointResumeFence(filepath.Join(t.TempDir(), "absent"), id); err != nil {
		t.Fatal("absent journal fenced the operation", err)
	}
	for _, suffix := range []string{".abort-intent.json", ".ordinary-execution-intent.json", ".ordinary-terminal-intent.json", ".resume-retirement-intent.json"} {
		for _, kind := range []string{"record", "directory", "dangling-link"} {
			t.Run(strings.TrimSuffix(strings.TrimPrefix(suffix, "."), ".json")+"/"+kind, func(t *testing.T) {
				dir := fresh(t)
				path := filepath.Join(dir, id+suffix)
				var err error
				switch kind {
				case "record":
					err = os.WriteFile(path, []byte("{}\n"), 0600)
				case "directory":
					err = os.Mkdir(path, 0700)
				case "dangling-link":
					err = os.Symlink(filepath.Join(dir, "missing"), path)
				}
				if err != nil {
					t.Fatal(err)
				}
				if err = checkpointResumeFence(dir, id); err != ErrRecoveryRequired {
					t.Fatalf("%s %s did not fence its operation: %v", id+suffix, kind, err)
				}
				if err = checkpointResumeFence(dir, other); err != nil {
					t.Fatalf("%s %s fenced another operation: %v", id+suffix, kind, err)
				}
			})
		}
	}
}
