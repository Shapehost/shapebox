package androidruntime

// Stage diagnostics expose only source-defined phase names. Child command
// output, arguments, environment and error text never enter this error.
type startupStage string

type startupStageError struct{ stage startupStage }

func (e startupStageError) Error() string { return StartupFailureMessage(e) }
func (e startupStageError) Unwrap() error { return ErrUnconfirmed }

// StartupFailureMessage returns one safe service diagnostic. Only a direct,
// known startup error may name a stage. Never format or unwrap other errors.
func StartupFailureMessage(err error) string {
	if e, ok := err.(startupStageError); ok {
		switch e.stage {
		case "startup_identity", "startup_lock", "storage", "docker_info",
			"firewall_input", "firewall_forward",
			"image_list", "image_archive", "image_load", "image_inspect",
			"container_list", "container_create", "container_inspect_before",
			"container_image_profile", "container_start", "container_inspect_after",
			"adb_connect", "text_helper":
			return "Android startup unconfirmed (stage=" + string(e.stage) + ")"
		}
	}
	return "Android startup unconfirmed"
}

// ValidSecurityOptions permits Docker's implicit privileged SELinux label
// default, but never arbitrary security overrides or multiple options.
func ValidSecurityOptions(privileged bool, options []string) bool {
	return privileged && (len(options) == 0 || len(options) == 1 && options[0] == "label=disable")
}
