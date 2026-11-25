package main

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strings"
)

func validateHistoricalRecoveryFlags(enabled, files, preview, desktop, terminal bool) error {
	if enabled && (files || preview || desktop || terminal) {
		return errors.New("historical recovery cannot enable relays or preview")
	}
	return nil
}

func startControlPlaneMaintenance(ctx context.Context, historical bool, run func(context.Context)) func() {
	if historical {
		return func() {}
	}
	child, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); run(child) }()
	return func() { cancel(); <-done }
}

var recoveryProjectID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
var recoveryObjectID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// This is only an outer restriction: existing origin, CSRF, session, mTLS,
// membership and exact execution-grant authorization still run unchanged.
func historicalRecoveryAllowed(r *http.Request) bool {
	if r.URL == nil || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" {
		return false
	}
	p := r.URL.Path
	if r.Method == http.MethodGet {
		switch p {
		case "/healthz", "/readyz", "/v1/session", "/v1/projects", "/v1/nodes":
			return true
		}
	}
	if r.Method == http.MethodPost {
		switch p {
		case "/v1/login", "/v1/logout", "/v1/node-certificate-recoveries/redeem",
			"/v1/nodes/commands/desired",
			"/v1/nodes/commands/observe",
			"/v1/nodes/commands/stopped",
			"/v1/nodes/commands/authorize-delete",
			"/v1/nodes/commands/deleted",
			"/v1/nodes/checkpoints/ordinary-resume-recovery-next",
			"/v1/nodes/checkpoints/ordinary-resume-recovery-prepare-authorize",
			"/v1/nodes/checkpoints/ordinary-resume-recovery-authorize",
			"/v1/nodes/checkpoints/ordinary-resume-recovery-complete",
			"/v1/nodes/checkpoints/ordinary-resume-recovery-repair-next",
			"/v1/nodes/checkpoints/ordinary-resume-recovery-repair-prepare-authorize",
			"/v1/nodes/checkpoints/ordinary-resume-recovery-repair-authorize",
			"/v1/nodes/checkpoints/ordinary-resume-recovery-repair-complete",
			"/v1/nodes/checkpoints/ordinary-resume-disposal-next",
			"/v1/nodes/checkpoints/ordinary-resume-disposal-prepare-authorize",
			"/v1/nodes/checkpoints/ordinary-resume-disposal-authorize",
			"/v1/nodes/checkpoints/ordinary-resume-disposal-complete",
			"/v1/nodes/checkpoints/ordinary-resume-disposal-repair-next",
			"/v1/nodes/checkpoints/ordinary-resume-disposal-repair-prepare-authorize",
			"/v1/nodes/checkpoints/ordinary-resume-disposal-repair-authorize",
			"/v1/nodes/checkpoints/ordinary-resume-cleanup-next",
			"/v1/nodes/checkpoints/ordinary-resume-cleanup-prepare-authorize",
			"/v1/nodes/checkpoints/ordinary-resume-cleanup-authorize",
			"/v1/nodes/checkpoints/ordinary-resume-cleanup-complete",
			"/v1/nodes/checkpoints/ordinary-resume-cleanup-repair-next",
			"/v1/nodes/checkpoints/ordinary-resume-cleanup-repair-prepare-authorize",
			"/v1/nodes/checkpoints/ordinary-resume-cleanup-repair-authorize",
			"/v1/nodes/checkpoints/next",
			"/v1/nodes/checkpoints/resume-retirement-prepare-authorize",
			"/v1/nodes/checkpoints/resume-retirement-authorize",
			"/v1/nodes/checkpoints/resume-retirement-complete",
			"/v1/nodes/checkpoints/resume-disposal-next",
			"/v1/nodes/checkpoints/resume-disposal-prepare-authorize",
			"/v1/nodes/checkpoints/resume-disposal-authorize",
			"/v1/nodes/checkpoints/resume-disposal-complete":
			return true
		}
	}
	parts := strings.Split(p, "/")
	if len(parts) == 5 && parts[0] == "" && parts[1] == "v1" && parts[2] == "nodes" && recoveryObjectID.MatchString(parts[3]) && parts[4] == "certificate-recovery" {
		return r.Method == http.MethodPost
	}
	// Cancelling a recovery ticket this server issued (INS-08) only removes
	// authority.
	if len(parts) == 7 && parts[0] == "" && parts[1] == "v1" && parts[2] == "nodes" && recoveryObjectID.MatchString(parts[3]) && parts[4] == "certificate-recoveries" && recoveryObjectID.MatchString(parts[5]) && parts[6] == "cancel" {
		return r.Method == http.MethodPost
	}
	if len(parts) < 5 || parts[0] != "" || parts[1] != "v1" || parts[2] != "projects" || !recoveryProjectID.MatchString(parts[3]) {
		return false
	}
	if r.Method == http.MethodGet {
		if len(parts) == 5 && parts[4] == "machines" {
			return true
		}
		if len(parts) == 6 && (parts[4] == "checkpoints" || parts[4] == "operations") && recoveryObjectID.MatchString(parts[5]) {
			return true
		}
		return len(parts) == 8 && parts[4] == "machines" && recoveryObjectID.MatchString(parts[5]) && parts[6] == "checkpoint-resume-disposals" && recoveryObjectID.MatchString(parts[7])
	}
	if r.Method != http.MethodPost || len(parts) != 7 || parts[4] != "machines" || !recoveryObjectID.MatchString(parts[5]) {
		return false
	}
	switch parts[6] {
	case "checkpoint-resume-retire", "checkpoint-resume-dispose",
		"checkpoint-ordinary-resume-recover", "checkpoint-ordinary-resume-recovery-repair",
		"checkpoint-ordinary-resume-dispose", "checkpoint-ordinary-resume-disposal-repair",
		"checkpoint-ordinary-resume-cleanup", "checkpoint-ordinary-resume-cleanup-repair",
		"stop", "delete":
		return true
	}
	return false
}
func historicalRecoveryHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !historicalRecoveryAllowed(r) {
			http.Error(w, "route unavailable in historical recovery mode", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
