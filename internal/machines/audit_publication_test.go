package machines

import (
	"slices"
	"testing"

	"github.com/ccycv/agents-cloud/internal/audit"
)

// The collection reassignment records its disposition as the audit reason
// code (SEC-07), so the registry's closed reasons are exactly the
// dispositions the store accepts.
func TestCollectionDispositionsAreAuditReasons(t *testing.T) {
	if want := []string{CollectionSourceRevoked, CollectionSourceDeclaredLost}; !slices.Equal(audit.CollectionReassignReasons, want) || !slices.Equal(audit.Actions["publication.collection.reassign"].Reasons, want) {
		t.Fatal(audit.CollectionReassignReasons, want)
	}
}
