package localhelper

import (
	"encoding/json"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"log"
)

// logQualificationRetention writes one qualification retention prune that
// did not complete to the service journal (stderr, captured by systemd), as
// one JSON line. The event carries only fixed words and a count: no
// operation IDs, paths or error text. Without it a prune that kept failing
// would stop retention with no sign until a record cap blocked the lane.
func logQualificationRetention(e hostruntime.QualificationRetentionEvent) {
	raw, _ := json.Marshal(e)
	log.Printf("%s", raw)
}

// logQualificationProbeRetry writes one allow-probe retry decision of the
// renewal smoke to the service journal as one JSON line. A refused retry
// (outcome "refused") leaves no record in the receipt, so this line is its
// only evidence; an operator reads it before running qualification-recover
// on an allow-stage failure (docs/operator/nodes.md). The event carries the
// operation ID, fixed words, counter names and host-measured numbers only.
func logQualificationProbeRetry(e hostruntime.AllowProbeRetryEvent) {
	raw, _ := json.Marshal(e)
	log.Printf("%s", raw)
}
