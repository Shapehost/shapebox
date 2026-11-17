package machines

import "testing"

// Publication retention actions are first-class operation labels, not "other".
func TestPublicationRetentionOperationLabels(t *testing.T) {
	for _, action := range []string{"snapshot.publication.delete", "snapshot.publication.delete.revoke", "snapshot.publication.collection.reassign"} {
		if got := OperationType(action); got != action {
			t.Fatalf("OperationType(%q) = %q", action, got)
		}
		if got := OperationClass(action); got != "publication" {
			t.Fatalf("OperationClass(%q) = %q", action, got)
		}
	}
	if got := OperationClass("snapshot.publications"); got != "other" {
		t.Fatal("unrelated action classified as publication", got)
	}
}
