package localhelper

import (
	"encoding/json"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"log"
)

// Existing service stderr is captured by systemd's journal. This event adds no
// protected ownership files and is not a receipt or authority to retry a launch.
func logCheckpointResumeFailure(c hostruntime.ResumeCommand, err error) {
	stage, class, probe := hostruntime.CheckpointResumeDiagnostic(err)
	if err == nil {
		stage, class = "response_validation", "invalid_result"
	}
	event := struct {
		Version       int    `json:"version"`
		Event         string `json:"event"`
		CheckpointID  string `json:"checkpoint_id"`
		OperationID   string `json:"operation_id"`
		CommandSHA256 string `json:"command_sha256"`
		Stage         string `json:"stage"`
		Class         string `json:"class"`
		Probe         string `json:"probe,omitempty"`
	}{1, "checkpoint_resume_failure", c.Manifest.CheckpointID, c.Identity.OperationID, c.SHA256(), stage, class, probe}
	raw, _ := json.Marshal(event)
	log.Printf("%s", raw)
}
