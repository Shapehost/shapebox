package hostruntime

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/ccycv/agents-cloud/internal/vmm/firecracker"
)

// FailureCauseVersion is the only FailureCause version.
const FailureCauseVersion = 1

// MaxFailureCauseMessage bounds FailureCause.Message in bytes.
const MaxFailureCauseMessage = 96

// FailureCause is the typed, bounded cause of a failed helper operation
// (CKP-12). It crosses the helper → node-agent → control-plane path, so every
// field is built from host code only:
//
//   - Stage, Class and Probe are the fixed enums of CheckpointResumeDiagnostic,
//     plus the transition stages, the suspend stages (suspendFailureStages)
//     and the suspend class "intent_retained" (CKP-105 follow-up S1).
//   - Errno is a kernel error number found in the error chain, ErrnoName its
//     symbolic name from the x/sys table.
//   - Message joins host-authored detail strings (withHostDetail), the program
//     name and exit status of a bounded host command, and the method, endpoint
//     and HTTP status of a Firecracker API refusal. It never contains
//     err.Error() text, guest output, paths, addresses, grants or request
//     bodies: Error() of a wrapped error is never read.
//
// A cause is diagnostic evidence only. It never authorizes a retry, a cleanup
// or a recovery, and it is not shown to tenants.
type FailureCause struct {
	Version   int    `json:"version"`
	Stage     string `json:"stage"`
	Class     string `json:"class"`
	Probe     string `json:"probe,omitempty"`
	Errno     int    `json:"errno,omitempty"`
	ErrnoName string `json:"errno_name,omitempty"`
	Message   string `json:"message,omitempty"`
}

var (
	failureMessagePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9 _:-]*$`)
	errnoNamePattern      = regexp.MustCompile(`^E[A-Z0-9]{1,15}$`)
	failureWordPattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
)

// Valid reports whether every field is in its fixed set or bound.
func (c FailureCause) Valid() bool {
	if c.Version != FailureCauseVersion {
		return false
	}
	if !resumeDiagnosticStages[c.Stage] && !transitionResumeStages[c.Stage] && !suspendFailureStages[c.Stage] && c.Stage != "unknown" && c.Stage != "response_validation" {
		return false
	}
	if !resumeDiagnosticClasses[c.Class] && c.Class != "invalid_result" && c.Class != SuspendIntentRetainedClass {
		return false
	}
	// The intent_retained refusal happens before any suspend step runs.
	if c.Class == SuspendIntentRetainedClass && c.Stage != "unknown" {
		return false
	}
	if c.Probe != "" && (c.Stage != "network_probe" || !resumeDiagnosticProbes[c.Probe]) {
		return false
	}
	if c.Errno < 0 || c.Errno > 4095 || (c.Errno == 0) != (c.ErrnoName == "") || (c.ErrnoName != "" && !errnoNamePattern.MatchString(c.ErrnoName)) {
		return false
	}
	return c.Message == "" || (len(c.Message) <= MaxFailureCauseMessage && failureMessagePattern.MatchString(c.Message) && !strings.HasSuffix(c.Message, " "))
}

// FailureCauser is implemented by errors that carry a decoded FailureCause,
// such as the helper client's rejection error.
type FailureCauser interface {
	FailureCause() (FailureCause, bool)
}

// FailureCauseOf returns the valid cause carried by err, if any.
func FailureCauseOf(err error) (FailureCause, bool) {
	var carrier FailureCauser
	if !errors.As(err, &carrier) || carrier == nil {
		return FailureCause{}, false
	}
	c, ok := carrier.FailureCause()
	if !ok || !c.Valid() {
		return FailureCause{}, false
	}
	return c, true
}

// CheckpointResumeFailureCause projects a failed Resume onto a FailureCause.
// err == nil with an invalid result is the helper's response_validation case.
func CheckpointResumeFailureCause(err error) FailureCause {
	if err == nil {
		return FailureCause{Version: FailureCauseVersion, Stage: "response_validation", Class: "invalid_result"}
	}
	stage, class, probe := CheckpointResumeDiagnostic(err)
	return failureCauseDetails(err, FailureCause{Version: FailureCauseVersion, Stage: stage, Class: class, Probe: probe})
}

// CheckpointSuspendFailureCause projects a failed Suspend onto a
// FailureCause for the helper's diagnostic log and the suspend 409's cause
// header. Stage is the suspend step after the intent that failed
// (suspendFailureStages, from CheckpointSuspendFailure), or "unknown" for a
// refusal before the intent. Class is ErrSuspendIntentRetained's
// "intent_retained" or the resume diagnostic class; Errno and the
// host-authored Message (for example "checkpoint snapshot create") add
// detail. err == nil with an invalid result is the helper's
// response_validation case.
func CheckpointSuspendFailureCause(err error) FailureCause {
	if err == nil {
		return FailureCause{Version: FailureCauseVersion, Stage: "response_validation", Class: "invalid_result"}
	}
	_, class, _ := CheckpointResumeDiagnostic(err)
	stage := "unknown"
	var failure *CheckpointSuspendFailure
	if errors.As(err, &failure) && failure != nil && suspendFailureStages[failure.Stage] {
		stage = failure.Stage
	}
	if errors.Is(err, ErrSuspendIntentRetained) {
		stage, class = "unknown", SuspendIntentRetainedClass
	}
	return failureCauseDetails(err, FailureCause{Version: FailureCauseVersion, Stage: stage, Class: class})
}

// TransitionResumeFailureCause projects a failed transition resume
// preparation or launch onto a FailureCause (CKP-12). It is
// CheckpointResumeFailureCause with the transition-only stages also named:
// the launch shares the ordinary runtime boot stages, and the steps before
// the boot are tagged with transitionResumeStages. err == nil with an
// invalid result is the helper's response_validation case.
func TransitionResumeFailureCause(err error) FailureCause {
	if err == nil {
		return FailureCause{Version: FailureCauseVersion, Stage: "response_validation", Class: "invalid_result"}
	}
	stage, class, probe := CheckpointResumeDiagnostic(err)
	var failure *CheckpointResumeFailure
	if stage == "unknown" && errors.As(err, &failure) && failure != nil && transitionResumeStages[failure.Stage] {
		stage = failure.Stage
	}
	return failureCauseDetails(err, FailureCause{Version: FailureCauseVersion, Stage: stage, Class: class, Probe: probe})
}

// TransitionRefusalCause is the cause of a transition request the helper
// refuses before its manager runs (stale node generation, invalid
// authority). stage must be a transition stage, class a fixed class and
// detail a host source constant; any other value yields an invalid cause,
// which is never sent.
func TransitionRefusalCause(stage, class, detail string) FailureCause {
	c := FailureCause{Version: FailureCauseVersion, Stage: stage, Class: class, Message: detail}
	if !transitionResumeStages[stage] || !c.Valid() {
		return FailureCause{}
	}
	return c
}

// TransitionOnlyStage reports whether stage is named only by transition
// resume causes; an ordinary resume report never carries one.
func TransitionOnlyStage(stage string) bool { return transitionResumeStages[stage] }

// failureCauseDetails adds the errno and the host-authored message details
// found in err's chain to c.
func failureCauseDetails(err error, c FailureCause) FailureCause {
	var details []string
	add := func(d string) {
		if d == "" || len(d) > MaxFailureCauseMessage || !failureMessagePattern.MatchString(d) {
			return
		}
		for _, old := range details {
			if old == d {
				return
			}
		}
		details = append(details, d)
	}
	visited := 0
	var walk func(error)
	walk = func(e error) {
		for e != nil && visited < 64 {
			visited++
			switch v := e.(type) {
			case syscall.Errno:
				if c.Errno == 0 && v > 0 && v <= 4095 {
					if name := errnoName(v); errnoNamePattern.MatchString(name) {
						c.Errno, c.ErrnoName = int(v), name
					}
				}
			case *hostDetailError:
				add(v.detail)
			case *hostCommandError:
				if failureWordPattern.MatchString(v.program) {
					if v.exit >= 0 && v.exit <= 255 {
						add(v.program + " exit " + strconv.Itoa(v.exit))
					} else {
						add(v.program + " did not exit")
					}
				}
			case *firecracker.APIError:
				add(firecrackerAPIDetail(v))
			}
			if joined, ok := e.(interface{ Unwrap() []error }); ok {
				for _, inner := range joined.Unwrap() {
					walk(inner)
				}
				return
			}
			e = errors.Unwrap(e)
		}
	}
	walk(err)
	for _, d := range details {
		next := d
		if c.Message != "" {
			next = c.Message + ": " + d
		}
		if len(next) > MaxFailureCauseMessage {
			break
		}
		c.Message = next
	}
	return c
}

// firecrackerAPIDetail keeps only the method, the fixed API endpoint words
// and the HTTP status; the Firecracker fault text is never copied.
func firecrackerAPIDetail(e *firecracker.APIError) string {
	if e == nil || e.StatusCode < 100 || e.StatusCode > 599 {
		return ""
	}
	words := []string{"firecracker", strings.ToLower(e.Method)}
	for _, part := range strings.Split(strings.Trim(e.Path, "/"), "/") {
		if part != "" {
			words = append(words, strings.ToLower(part))
		}
	}
	for _, w := range words {
		if !failureWordPattern.MatchString(w) {
			return ""
		}
	}
	return strings.Join(words, " ") + " http " + strconv.Itoa(e.StatusCode)
}

// hostDetailError attaches a host-authored detail string to an error without
// changing its text or errors.Is/As behavior. detail must be a constant (or a
// concatenation of constants) in host source; it is still re-validated.
type hostDetailError struct {
	detail string
	err    error
}

func (e *hostDetailError) Error() string { return e.err.Error() }
func (e *hostDetailError) Unwrap() error { return e.err }
func withHostDetail(detail string, err error) error {
	if err == nil {
		return nil
	}
	return &hostDetailError{detail: detail, err: err}
}

// hostCommandError is a failed bounded host command. Error() keeps the
// caller's historical fixed text; program is the binary's base name.
type hostCommandError struct {
	text    string
	program string
	exit    int
}

func (e *hostCommandError) Error() string { return e.text }
