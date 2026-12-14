package soak

import "testing"

func TestActionOperationUsesAdmittedAction(t *testing.T) {
	checkpoint := `{"checkpoint":{"discovery":{"source":{"suspend_operation_id":"prior"}},"resume_command":{"operation_id":"next"}}}`
	for action, response := range map[string]string{
		"suspend": checkpoint, "resume": checkpoint,
		"start":           `{"machine":{"current_operation_id":"next","operation_id":"create"}}`,
		"stop":            `{"stop":{"operation_id":"next"}}`,
		"delete":          `{"deletion":{"operation_id":"next"}}`,
		"snapshot-delete": `{"operation":{"operation_id":"next"}}`,
	} {
		want := "next"
		if action == "suspend" {
			want = "prior"
		}
		got, err := actionOperation(action, []byte(response))
		if err != nil || got != want {
			t.Fatalf("%s operation %q: %v", action, got, err)
		}
		for _, invalid := range []string{"{", "null", `{"machine":{"operation_id":"create"}}`} {
			if got, err := actionOperation(action, []byte(invalid)); err == nil || got != "" {
				t.Fatalf("%s accepted %s", action, invalid)
			}
		}
	}
}
