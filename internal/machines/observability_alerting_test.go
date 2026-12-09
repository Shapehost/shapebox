package machines

import (
	"os"
	"regexp"
	"slices"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// ResumeFailureClasses must be exactly the classes hostruntime.FailureCause
// accepts, so no valid cause is exported as "other" and no label is dead.
func TestResumeFailureClassesMatchFailureCause(t *testing.T) {
	for _, c := range ResumeFailureClasses {
		if !(hostruntime.FailureCause{Version: hostruntime.FailureCauseVersion, Stage: "unknown", Class: c}).Valid() {
			t.Fatalf("class %q is not a valid failure cause class", c)
		}
	}
	if (hostruntime.FailureCause{Version: hostruntime.FailureCauseVersion, Stage: "unknown", Class: "other"}).Valid() {
		t.Fatal(`"other" must stay outside the cause classes`)
	}
	src, err := os.ReadFile("../hostruntime/checkpoint_resume_diagnostic.go")
	if err != nil {
		t.Fatal(err)
	}
	line := regexp.MustCompile(`(?m)^var resumeDiagnosticClasses = enumSet\((.*)\)$`).FindSubmatch(src)
	if line == nil {
		t.Fatal("resumeDiagnosticClasses declaration not found")
	}
	var want []string
	for _, m := range regexp.MustCompile(`"([a-z_]+)"`).FindAllSubmatch(line[1], -1) {
		want = append(want, string(m[1]))
	}
	want = append(want, "invalid_result")
	got := slices.Clone(ResumeFailureClasses)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("ResumeFailureClasses %v, FailureCause classes %v", got, want)
	}
}
