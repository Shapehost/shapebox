package machines

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

// S7a review groups, not permission to issue any of these grants after R1.
// Classify by the path that needs testing, including replay when the first
// call normally writes. Methods returning wrapped grants count too.
var transferGrantReview = map[string]string{
	"source execution, guest access or publication": `
 AuthorizeStart AuthorizeStop AuthorizeDelete AuthorizeSnapshot
 AuthorizePublication AuthorizePublicationRestore AuthorizePublicationRestoreAbort
 AuthorizeExec AuthorizeExecJob AuthorizeExecRetirement AuthorizeFile
 AuthorizeTerminalRequest TerminalDiscovery AuthorizeDesktopRequest DesktopDiscovery
 AuthorizePreviewRequest PreviewDiscovery AttachPreview AttachPreviewAdmitted
 AuthorizeFileTransfer FileTransferDiscovery`,
	"checkpoint and reboot reads": `
 AuthorizeCheckpointAbort AuthorizeCheckpointCleanup AuthorizeCheckpointColdContainedRecovery
 AuthorizeCheckpointColdDisposal AuthorizeCheckpointColdLaunchRecovery AuthorizeCheckpointCollect
 AuthorizeCheckpointDamageFence AuthorizeCheckpointDiscovery AuthorizeCheckpointSuspendAbort
 AuthorizeCheckpointSuspendResidueDisposal AuthorizeCheckpointTransitionOwnershipObservation
 AuthorizeSuspend AuthorizeRebootRetirement AuthorizeRebootPreparation AuthorizePreparedReboot`,
	"launch receipts and historical launch lookup": `
 AuthorizeResume AuthorizeCheckpointCold AuthorizeCheckpointTransitionResume AuthorizeDamageRecovery
 LookupCheckpointTransitionAuthorization`,
	"challenge or preparation reuse": `
 CheckpointDamageProbe CheckpointRecoveryProbe CheckpointRefusalProbe CheckpointSuspendRecoveryProbe
 PrepareCheckpointResumeDisposal PrepareCheckpointResumeRetirement
 PrepareCheckpointTransitionAmbiguous PrepareCheckpointTransitionAmbiguousDisposal
 PrepareCheckpointTransitionDisposal PrepareCheckpointTransitionPredecessorDisposal
 PrepareCheckpointTransitionResume PrepareCheckpointTransitionTerminal
 PrepareOrdinaryCleanupRepair PrepareOrdinaryDisposalRepair PrepareOrdinaryResumeCleanup
 PrepareOrdinaryResumeDisposal PrepareOrdinaryResumeRecovery PrepareOrdinaryResumeRecoveryRepair`,
	"execution history and replay": `
 AuthorizeCheckpointResumeDisposal AuthorizeCheckpointResumeRetirement
 AuthorizeCheckpointTransitionAmbiguous AuthorizeCheckpointTransitionAmbiguousDisposal
 AuthorizeCheckpointTransitionCleanup AuthorizeCheckpointTransitionCollect
 AuthorizeCheckpointTransitionDisposal AuthorizeCheckpointTransitionPredecessorDisposal
 AuthorizeCheckpointTransitionTerminal AuthorizeOrdinaryCleanupRepair AuthorizeOrdinaryDisposalRepair
 AuthorizeOrdinaryResumeCleanup AuthorizeOrdinaryResumeDisposal AuthorizeOrdinaryResumeRecovery
 AuthorizeOrdinaryResumeRecoveryRepair`,
	"additional write paths": `
 RequestCheckpointTransitionOwnershipObservation AuthorizeRebootCollection FileTransferCleanup`,
	"preview checks with empty open grant": "CheckPreviewAttachment RenewPreviewAttachment",
	"transition records with nested evidence": `
 RequestCheckpointTransitionCleanup RequestCheckpointTransitionDisposal RequestCheckpointTransitionNoDelivery
 RequestCheckpointTransitionRepair RequestCheckpointTransitionTerminal CompleteCheckpointTransitionCleanup
 CompleteCheckpointTransitionDisposal CompleteCheckpointTransitionTerminal`,
	"node qualification only": "AuthorizeQualificationProvenance",
}

// Inspect the exported result surface independently of names, signing helpers
// and SQL. This also sees grants loaded from storage or hidden from JSON.
// Opaque bytes, interfaces and callback side effects require separate review.
func transferGrantMethods(store reflect.Type) []string {
	var methods []string
	for i := 0; i < store.NumMethod(); i++ {
		m := store.Method(i)
		seen := map[reflect.Type]bool{}
		var carries func(reflect.Type) bool
		carries = func(t reflect.Type) bool {
			if seen[t] {
				return false
			}
			seen[t] = true
			if t == reflect.TypeFor[executiongrant.Grant]() {
				return true
			}
			switch t.Kind() {
			case reflect.Pointer, reflect.Array, reflect.Slice, reflect.Chan:
				return carries(t.Elem())
			case reflect.Map:
				return carries(t.Key()) || carries(t.Elem())
			case reflect.Struct:
				for j := 0; j < t.NumField(); j++ {
					if carries(t.Field(j).Type) {
						return true
					}
				}
			}
			return false
		}
		for j := 0; j < m.Type.NumOut(); j++ {
			if carries(m.Type.Out(j)) {
				methods = append(methods, m.Name)
				break
			}
		}
	}
	return methods
}

func TestTransferGrantReview(t *testing.T) {
	var want []string
	for _, group := range transferGrantReview {
		want = append(want, strings.Fields(group)...)
	}
	slices.Sort(want)
	got := transferGrantMethods(reflect.TypeFor[*Store]())
	for _, name := range got {
		if !slices.Contains(want, name) {
			t.Errorf("unclassified grant result from %s", name)
		}
	}
	for i, name := range want {
		if i > 0 && name == want[i-1] {
			t.Errorf("duplicate grant review for %s", name)
		}
		if !slices.Contains(got, name) {
			t.Errorf("stale grant review for %s", name)
		}
	}
	t.Logf("%d Store methods have grant-bearing result types", len(got))
}
