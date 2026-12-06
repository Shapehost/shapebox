//go:build !linux

package nodeteardown

import "context"

// Build refuses on unsupported platforms.
func Build(context.Context, Environment, Input) (Plan, error) {
	return Plan{}, &Refusal{Reason: RefusalUnsupportedPlatform}
}

// ProductionEnvironment is empty on unsupported platforms; Build refuses.
func ProductionEnvironment() Environment { return Environment{} }

// WritePlanFile refuses on unsupported platforms.
func WritePlanFile(string, []byte, []string) error {
	return &Refusal{Reason: RefusalUnsupportedPlatform}
}

// ReadProtectedFile refuses on unsupported platforms.
func ReadProtectedFile(string, int64) ([]byte, error) {
	return nil, &Refusal{Reason: RefusalUnsupportedPlatform}
}

// ForbiddenOutputRoots is empty on unsupported platforms.
func ForbiddenOutputRoots(string) []string { return nil }
