package localhelper

import (
	"context"
	"errors"
	"net/http"
	"os"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
)

func historicalHelperRoute(r *http.Request) bool {
	if r.Method != http.MethodPost || r.URL == nil || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" {
		return false
	}
	switch r.URL.Path {
	case "/v1/linux-runtime/retained-stopped", "/v1/linux-runtime/retained-delete":
		return true
	case checkpointPrefix + "ordinary-resume-cleanup", checkpointPrefix + "ordinary-resume-cleanup-prepare", checkpointPrefix + "ordinary-resume-cleanup-lookup", checkpointPrefix + "ordinary-resume-cleanup-progress":
		return true
	case checkpointPrefix + "ordinary-resume-disposal-progress", checkpointPrefix + "ordinary-resume-disposal-prepare", checkpointPrefix + "ordinary-resume-disposal", checkpointPrefix + "ordinary-resume-disposal-lookup", checkpointPrefix + "ordinary-resume-recovery-repair-prepare", checkpointPrefix + "ordinary-resume-recovery-repair", checkpointPrefix + "ordinary-resume-recovery-repair-lookup", checkpointPrefix + "ordinary-resume-recovery-prepare", checkpointPrefix + "ordinary-resume-recovery", checkpointPrefix + "ordinary-resume-recovery-lookup", checkpointPrefix + "transition-resume-lookup", checkpointPrefix + "resume-retirement-lookup", checkpointPrefix + "resume-retirement-prepare", checkpointPrefix + "resume-retirement", checkpointPrefix + "resume-disposal-lookup", checkpointPrefix + "resume-disposal-prepare", checkpointPrefix + "resume-disposal":
		return true
	}
	return false
}

// ServeHistoricalRecovery deliberately does not initialize ordinary helper
// delegation or qualification. Signed ordinary terminal recovery, retirement,
// disposal and committed transition receipt lookup are reachable; no transition
// preparation or launch is admitted.
func ServeHistoricalRecovery(ctx context.Context, c Config) (resultErr error) {
	if os.Geteuid() != 0 || c.HistoricalRecovery == nil {
		return errors.New("root historical recovery configuration required")
	}
	if err := bindLiveRecoveryState(&c); err != nil {
		return err
	}
	// Parse the original protected preflight config without observing a new
	// generation or applying/installing anything from it.
	if _, err := installer.LoadConfig(c.PreflightConfigFile); err != nil {
		return err
	}
	profile, err := hostruntime.LoadProfileForInspection(c.SmokeProfileFile)
	if err != nil {
		return err
	}
	// A retained root fenced for reboot recovery must refuse historical
	// recovery writers exactly as it refuses the ordinary fleet.
	profile = withRebootRecoveryFence(c, profile)
	trust, err := loadRuntimeTrust(c.RuntimeTrustFile)
	if err != nil {
		return err
	}
	manager, err := hostruntime.OpenRetainedRecoveryFleet(ctx, profile, *c.RuntimeCapacity, *c.HistoricalRecovery)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, manager.Close()) }()
	if c.ResumeRetirementPolicy != nil {
		if err = manager.ConfigureCheckpointResumeRetirementPolicy(*c.ResumeRetirementPolicy); err != nil {
			return err
		}
	}
	if c.OrdinaryResumeRecoveryPolicy != nil {
		if err = manager.ConfigureOrdinaryResumeRecoveryPolicy(*c.OrdinaryResumeRecoveryPolicy); err != nil {
			return err
		}
	}
	runtime := &runtimeHandler{manager: manager, trust: trust, historicalGeneration: c.HistoricalRecovery.NodeGenerationSHA256}
	return serveWithOperations(ctx, c, nil, nil, nil, nil, nil, runtime)
}
