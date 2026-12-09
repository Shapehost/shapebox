package localhelper

import (
	"encoding/json"
	"log"
	"net/http"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/resourcepolicy"
)

// VMMExitHeader carries the fixed hostruntime VMM exit class (INS-04) on a
// 409 for a runtime whose owned Firecracker process the helper found gone.
// It is optional: REV_S3 helpers never send it and REV_S3 node agents
// ignore it; the status and body are unchanged. It is evidence only and
// never authorizes a restart or a capacity release.
const VMMExitHeader = "X-Agents-Cloud-VMM-Exit"

// setVMMExit adds the class header when err carries a valid class.
func setVMMExit(w http.ResponseWriter, err error) {
	if class, ok := hostruntime.VMMExitClassOf(err); ok {
		w.Header().Set(VMMExitHeader, class)
	}
}

// decodeVMMExit accepts exactly one valid class and ignores anything else.
func decodeVMMExit(values []string) string {
	if len(values) != 1 || !hostruntime.ValidVMMExitClass(values[0]) {
		return ""
	}
	return values[0]
}

// logVMMExit writes one bounded JSON event per classified VMM exit to the
// helper's service journal. It holds only host-derived enums and counters.
func logVMMExit(r hostruntime.VMMExitReport) {
	if !hostruntime.ValidVMMExitClass(r.Class) || !operationIDValid(r.OperationID) {
		return
	}
	event := struct {
		Version      int    `json:"version"`
		Event        string `json:"event"`
		OperationID  string `json:"operation_id"`
		Class        string `json:"class"`
		Events       bool   `json:"memory_events_read"`
		OOM          uint64 `json:"oom"`
		OOMKill      uint64 `json:"oom_kill"`
		OOMGroupKill uint64 `json:"oom_group_kill"`
	}{1, "persistent_vmm_exit", r.OperationID, r.Class, r.Events, r.OOM, r.OOMKill, r.OOMGroupKill}
	raw, _ := json.Marshal(event)
	log.Printf("%s", raw)
}

// reserveAncestorMemory gives the fleet's ancestor fence the installed
// policy's helper and node reservations (INS-04). A legacy configuration
// without a policy reserves nothing.
func reserveAncestorMemory(fleet interface {
	ReserveAncestorMemory(helperBytes, nodeBytes uint64) error
}, policy *resourcepolicy.Policy) error {
	if policy == nil {
		return nil
	}
	return fleet.ReserveAncestorMemory(policy.Host.HelperReserveBytes, policy.Host.NodeReserveBytes)
}
