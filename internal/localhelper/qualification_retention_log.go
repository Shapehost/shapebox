package localhelper

import (
	"encoding/json"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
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
