package androidruntime

// Stage diagnostics expose only source-defined phase names. Child command
// output, arguments, environment and error text never enter this error.
type startupStage string

type startupStageError struct{ stage startupStage }

func (e startupStageError) Error() string {
	return "Android startup unconfirmed (stage=" + string(e.stage) + ")"
}
func (e startupStageError) Unwrap() error { return ErrUnconfirmed }

// ValidSecurityOptions permits Docker's implicit privileged SELinux label
// default, but never arbitrary security overrides or multiple options.
func ValidSecurityOptions(privileged bool, options []string) bool {
	return privileged && (len(options) == 0 || len(options) == 1 && options[0] == "label=disable")
}
