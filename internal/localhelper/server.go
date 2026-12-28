package localhelper

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/telemetry"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type credentialListener struct {
	*net.UnixListener
	uid uint32
}

func (l credentialListener) Accept() (net.Conn, error) {
	for {
		c, e := l.AcceptUnix()
		if e != nil {
			return nil, e
		}
		uid, e := peerUID(c)
		if e == nil && uid == l.uid {
			return c, nil
		}
		c.Close()
	}
}

// Serve exposes bounded operations from a fixed, trusted configuration.
func Serve(ctx context.Context, c Config) error { return serveConfigured(ctx, c, false) }

// ServeDelegatedFleet is the installed fleet helper entry point. The fleet
// must acquire its global identity lock before preparing delegated cgroups.
func ServeDelegatedFleet(ctx context.Context, c Config) error {
	if c.RuntimeCapacity == nil || c.RuntimeTrustFile == "" || c.SmokeProfileFile == "" {
		return hostruntime.ErrInvalid
	}
	return serveConfigured(ctx, c, true)
}

func serveConfigured(ctx context.Context, c Config, delegated bool) (resultErr error) {
	if c.HistoricalRecovery != nil {
		return errors.New("historical recovery configuration requires helper-recovery command")
	}
	if os.Geteuid() != 0 {
		return errors.New("local helper must run as root")
	}
	if err := bindLiveRecoveryState(&c); err != nil {
		return err
	}
	config, err := installer.LoadConfig(c.PreflightConfigFile)
	if err != nil {
		return err
	}
	// INS-04: every classified VMM exit reaches the service journal.
	hostruntime.SetVMMExitReporter(logVMMExit)
	var runtime *runtimeHandler
	var smoke smokeOperation
	var generation generationOperation
	var stoppedStack stoppedStackOperation
	var limits candidateLimitsOperation
	var lookup smokeOperation
	var fence fenceOperation
	if c.SmokeProfileFile != "" {
		profile, err := hostruntime.LoadProfileForInspection(c.SmokeProfileFile)
		if err != nil {
			return err
		}
		profile = withRebootRecoveryFence(c, profile)
		fence = func(ctx context.Context, id string) (hostruntime.FenceReceipt, error) {
			return hostruntime.Fence(ctx, profile, id)
		}
		lookup = func(ctx context.Context, id string) (hostruntime.Receipt, error) {
			return hostruntime.Lookup(ctx, profile, id)
		}
		qualificationProfile := profile
		// qualificationProfile is read at call time, as before: the
		// qualification lane below may replace it.
		policy := helperPreflightObserver(config, installer.Observe, func(s installer.Snapshot) error {
			return installer.ValidateRuntimeWorkspace(s, qualificationProfile.Workspace)
		})
		// Every generation consumer (the public observation, runtime requests and
		// reboot preparation) shares this one coalescer. A caller only receives
		// a validation that started after it arrived; see coalesceGeneration.
		generation = coalesceGeneration(func(ctx context.Context) (hostruntime.GenerationObservation, error) {
			return hostruntime.ObserveGenerationWithPolicy(resourceContext(ctx, c), qualificationProfile, policy)
		})
		if c.RuntimeTrustFile != "" {
			trust, e := loadRuntimeTrust(c.RuntimeTrustFile)
			if e != nil {
				return e
			}
			if c.RuntimeCapacity != nil {
				var manager *hostruntime.PersistentFleet
				if delegated {
					manager, e = hostruntime.NewDelegatedPersistentFleet(ctx, profile, *c.RuntimeCapacity)
				} else {
					manager, e = hostruntime.NewPersistentFleet(ctx, profile, *c.RuntimeCapacity)
				}
				if e != nil {
					return e
				}
				defer func() { resultErr = errors.Join(resultErr, manager.Close()) }()
				// INS-04: admission leaves the policy's helper and node
				// reservations free in the ancestor cgroups it re-reads.
				if e = reserveAncestorMemory(manager, c.ResourcePolicy); e != nil {
					return e
				}
				if c.OrdinaryResumeRecoveryPolicy != nil {
					if e = manager.ConfigureOrdinaryResumeRecoveryPolicy(*c.OrdinaryResumeRecoveryPolicy); e != nil {
						return e
					}
				}
				if c.ResumeRetirementPolicy != nil {
					if e = manager.ConfigureCheckpointResumeRetirementPolicy(*c.ResumeRetirementPolicy); e != nil {
						return e
					}
				}
				if c.QualificationReserve != nil {
					if profile.UID == *c.AllowedUID || profile.GID == c.SocketGID {
						return hostruntime.ErrInvalid
					}
					qualificationProfile, e = manager.EnableQualificationLane(*c.QualificationReserve)
					if e != nil {
						return e
					}
					if e = manager.SetQualificationRetentionReport(logQualificationRetention); e != nil {
						return e
					}
					if e = manager.SetQualificationProbeRetryReport(logQualificationProbeRetry); e != nil {
						return e
					}
					smoke = func(ctx context.Context, id string) (hostruntime.Receipt, error) {
						return manager.RunQualification(resourceContext(ctx, c), id, policy)
					}
					lookup = manager.LookupQualification
					fence = manager.FenceQualification
				}
				generation = fleetProfileGeneration(generation)
				runtime = &runtimeHandler{manager: manager, trust: trust, generation: generation, transitionPolicy: policy, transitionContext: func(ctx context.Context) context.Context { return resourceContext(ctx, c) }}
			} else {
				manager, e := hostruntime.NewPersistentManager(ctx, profile)
				if e != nil {
					return e
				}
				defer func() { resultErr = errors.Join(resultErr, manager.Close()) }()
				runtime = &runtimeHandler{manager: manager, trust: trust, generation: generation, transitionPolicy: policy, transitionContext: func(ctx context.Context) context.Context { return resourceContext(ctx, c) }}
			}
		}
		// The stopped probe uses the same initialized profile and policy,
		// but cannot measure the node process. Never give it to a generation
		// consumer or inject resourceContext into this one observation.
		if runtime != nil && c.ResourcePolicy != nil {
			limits = func(ctx context.Context, challenge string) (hostruntime.CandidateLimits, error) {
				return hostruntime.ObserveCandidateLimitsWithPolicy(ctx, qualificationProfile, policy, challenge)
			}
			stoppedStack = func(ctx context.Context) (hostruntime.StoppedStackObservation, error) {
				return hostruntime.ObserveStoppedStackWithPolicy(ctx, qualificationProfile, policy)
			}
		}
		if runtime != nil && c.RebootRecovery != nil {
			runtime.rebootRecovery = &hostruntime.RebootRecoveryPolicy{StateDirectory: c.RebootRecovery.StateDirectory, StateDirectoryIdentity: c.RebootRecovery.StateDirectoryIdentity, AllowedParents: append([]string(nil), c.RebootRecovery.AllowedParents...), NodeID: runtime.trust.NodeID, PublicKey: runtime.trust.PublicKey}
		}
		if smoke == nil {
			smoke = func(ctx context.Context, id string) (hostruntime.Receipt, error) {
				return hostruntime.RunWithPolicy(resourceContext(ctx, c), profile, id, policy)
			}
		}
	}
	return serveWithStack(ctx, c, stoppedStack, limits, func(ctx context.Context) (installer.Snapshot, error) { return installer.Observe(ctx, config) }, smoke, generation, lookup, fence, runtime)
}
func serve(ctx context.Context, c Config, observe func(context.Context) (installer.Snapshot, error)) error {
	return serveWithSmoke(ctx, c, observe, nil)
}
func serveWithSmoke(ctx context.Context, c Config, observe func(context.Context) (installer.Snapshot, error), smoke smokeOperation, generations ...generationOperation) error {
	var generation generationOperation
	if len(generations) > 0 {
		generation = generations[0]
	}
	return serveWithOperations(ctx, c, observe, smoke, generation, nil, nil)
}
func serveWithOperations(ctx context.Context, c Config, observe func(context.Context) (installer.Snapshot, error), smoke smokeOperation, generation generationOperation, lookup smokeOperation, fence fenceOperation, runtimes ...*runtimeHandler) error {
	return serveWithStack(ctx, c, nil, nil, observe, smoke, generation, lookup, fence, runtimes...)
}

func serveWithStack(ctx context.Context, c Config, stoppedStack stoppedStackOperation, limits candidateLimitsOperation, observe func(context.Context) (installer.Snapshot, error), smoke smokeOperation, generation generationOperation, lookup smokeOperation, fence fenceOperation, runtimes ...*runtimeHandler) error {
	// BRW-11: no child started while serving inherits NOTIFY_SOCKET.
	if err := DetachServiceNotification(); err != nil {
		return err
	}
	metrics := &hostruntime.GenerationMetrics{}
	generation = measuredGeneration(metrics, generation)
	for _, runtime := range runtimes {
		if runtime != nil {
			runtime.generation = measuredGeneration(metrics, runtime.generation)
			// Preparation must capture the measured callback, including
			// when its worker starts a run shared with other requests.
			if runtime.rebootRecovery != nil && runtime.rebootPreparations == nil {
				runtime.rebootPreparations = hostruntime.NewRebootPreparationManager(ctx, *runtime.rebootRecovery, runtime.generation)
				defer runtime.rebootPreparations.Close()
			}
		}
	}

	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := os.Lstat(c.SocketPath); !os.IsNotExist(err) {
		return errors.New("socket path already exists or cannot be inspected")
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: c.SocketPath, Net: "unix"})
	if err != nil {
		return err
	}
	listener.SetUnlinkOnClose(false)
	st, err := os.Lstat(c.SocketPath)
	if err != nil {
		listener.Close()
		return err
	}
	defer func() {
		listener.Close()
		now, e := os.Lstat(c.SocketPath)
		if e == nil && now.Mode()&os.ModeSocket != 0 && os.SameFile(st, now) {
			os.Remove(c.SocketPath)
		}
	}()
	if err = os.Chown(c.SocketPath, 0, int(c.SocketGID)); err != nil {
		return err
	}
	if err = os.Chmod(c.SocketPath, 0660); err != nil {
		return err
	}
	serveCtx, cancelHandlers := context.WithCancel(ctx)
	defer cancelHandlers()
	var admission sync.Mutex
	var handlers sync.WaitGroup
	shuttingDown := false
	slots := make(chan struct{}, 4)
	smokeSlots := make(chan struct{}, 1)
	runtimeSlots := smokeSlots
	if c.QualificationReserve != nil {
		runtimeSlots = make(chan struct{}, 4)
	}
	desktopStreams := make(chan struct{}, 2)
	previewStreams := make(chan struct{}, 4)
	previewControls := make(chan struct{}, 4)
	desktopControls := make(chan struct{}, 2)
	execSlots := make(chan struct{}, 2)
	// Long-running job control calls are short and polled; their own gate keeps
	// polling from occupying bounded exec or lifecycle slots.
	jobSlots := make(chan struct{}, 4)
	importWriteSlots := make(chan struct{}, 1)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		admission.Lock()
		if shuttingDown {
			admission.Unlock()
			http.Error(w, "helper shutting down", http.StatusServiceUnavailable)
			return
		}
		handlers.Add(1)
		admission.Unlock()
		defer handlers.Done()
		w.Header().Set("Cache-Control", "no-store")
		if c.HistoricalRecovery != nil && !historicalHelperRoute(r) {
			http.Error(w, "route unavailable in historical helper recovery", http.StatusForbidden)
			return
		}
		if r.URL.Path == generationMetricsPath {
			serveGenerationMetrics(w, r, metrics)
			return
		}
		if r.URL.Path == ProcessMetricsPath {
			serveProcessMetrics(w, r)
			return
		}
		r = r.WithContext(context.WithValue(helperRequestContext(r), generationOperationKey{}, generationMetricOperation(r.URL.Path)))

		if strings.HasPrefix(r.URL.Path, "/v1/linux-runtime/") {
			var runtime *runtimeHandler
			if len(runtimes) > 0 {
				runtime = runtimes[0]
			}
			if strings.HasPrefix(r.URL.Path, previewPrefix) {
				gate := previewControls
				if r.URL.Path == previewPrefix+"open" {
					gate = previewStreams
				}
				select {
				case gate <- struct{}{}:
					defer func() { <-gate }()
				default:
					http.Error(w, "preview busy", 503)
					return
				}
				runtime.ServeHTTP(w, r)
				return
			}
			if strings.HasPrefix(r.URL.Path, desktopPrefix) {
				gate := desktopControls
				if r.URL.Path == desktopPrefix+"open" {
					gate = desktopStreams
				}
				select {
				case gate <- struct{}{}:
					defer func() { <-gate }()
				default:
					http.Error(w, "desktop busy", 503)
					return
				}
				runtime.ServeHTTP(w, r)
				return
			}
			if r.URL.Path == publicationRestorePrefix+"write" {
				select {
				case importWriteSlots <- struct{}{}:
					defer func() { <-importWriteSlots }()
				default:
					http.Error(w, "import write busy", 503)
					return
				}
				runtime.ServeHTTP(w, r)
				return
			}
			if r.URL.Path == "/v1/linux-runtime/exec-job" {
				select {
				case jobSlots <- struct{}{}:
					defer func() { <-jobSlots }()
				default:
					http.Error(w, "exec job busy", 503)
					return
				}
				runtime.ServeHTTP(w, r)
				return
			}
			// Guest commands have their own small gate so bounded execution cannot
			// consume every lifecycle slot and prevent stop/delete cancellation.
			if r.URL.Path == "/v1/linux-runtime/exec" || r.URL.Path == "/v1/linux-runtime/file" || r.URL.Path == "/v1/linux-runtime/pty" || r.URL.Path == "/v1/linux-runtime/pty-discovery" {
				select {
				case execSlots <- struct{}{}:
					defer func() { <-execSlots }()
				default:
					http.Error(w, "exec busy", 503)
					return
				}
				runtime.ServeHTTP(w, r)
				return
			}
			select {
			case runtimeSlots <- struct{}{}:
				defer func() { <-runtimeSlots }()
			default:
				http.Error(w, "runtime busy", 503)
				return
			}
			runtime.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == "/v1/linux-smoke/generation" || r.URL.Path == stoppedStackPath || r.URL.Path == candidateLimitsPath {
			select {
			case smokeSlots <- struct{}{}:
				defer func() { <-smokeSlots }()
			default:
				http.Error(w, "smoke busy", 503)
				return
			}
			if r.URL.Path == candidateLimitsPath {
				serveCandidateLimits(w, r, limits)
				return
			}
			if r.URL.Path == stoppedStackPath {
				serveStoppedStack(w, r, stoppedStack)
				return
			}
			serveGeneration(w, r, generation)
			return
		}
		if r.URL.Path == "/v1/linux-smoke/fence" {
			select {
			case smokeSlots <- struct{}{}:
				defer func() { <-smokeSlots }()
			default:
				http.Error(w, "smoke busy", 503)
				return
			}
			serveFence(w, r, fence)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/v1/linux-smoke/receipts/") {
			select {
			case smokeSlots <- struct{}{}:
				defer func() { <-smokeSlots }()
			default:
				http.Error(w, "smoke busy", 503)
				return
			}
			serveLookup(w, r, lookup)
			return
		}
		if r.URL.Path == "/v1/linux-smoke" {
			select {
			case smokeSlots <- struct{}{}:
				defer func() { <-smokeSlots }()
			default:
				http.Error(w, "smoke busy", http.StatusServiceUnavailable)
				return
			}
			serveSmoke(w, r, smoke)
			return
		}
		if r.Method != "GET" || r.URL.Path != "/v1/probe" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			http.Error(w, "invalid probe request", http.StatusBadRequest)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			http.Error(w, "helper busy", http.StatusServiceUnavailable)
			return
		}
		probeCtx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		snapshot, e := observe(probeCtx)
		if e != nil {
			http.Error(w, "probe unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(ProbeResponse{Version: ProtocolVersion, Scope: ProbeScope, Ready: false, Snapshot: snapshot})
	})
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 130 * time.Second, IdleTimeout: 2 * time.Second, MaxHeaderBytes: 4096, BaseContext: func(net.Listener) context.Context { return serveCtx }}
	if c.HistoricalRecovery == nil && len(runtimes) > 0 && runtimes[0] != nil {
		if recovery, ok := runtimes[0].manager.(operatorRecoveryRuntime); ok {
			stopRecovery, e := startOperatorRecovery(serveCtx, c, recovery, func() (func(), bool) {
				admission.Lock()
				defer admission.Unlock()
				if shuttingDown {
					return nil, false
				}
				handlers.Add(1)
				return handlers.Done, true
			})
			if e != nil {
				return e
			}
			defer stopRecovery()
		}
	}
	if err = notifyReady(); err != nil {
		return err
	}
	// Close admission before waiting: no handler can Add after shutdown begins.
	stopAdmission := func() { admission.Lock(); shuttingDown = true; admission.Unlock() }
	var watcher sync.WaitGroup
	watcher.Add(1)
	done := make(chan struct{})
	go func() {
		defer watcher.Done()
		select {
		case <-ctx.Done():
			stopAdmission()
			cancelHandlers()
			server.Close()
		case <-done:
		}
	}()
	err = server.Serve(credentialListener{listener, *c.AllowedUID})
	stopAdmission()
	cancelHandlers()
	server.Close()
	close(done)
	watcher.Wait()
	cleaned := make(chan struct{})
	go func() { handlers.Wait(); close(cleaned) }()
	timer := time.NewTimer(25 * time.Second)
	defer timer.Stop()
	select {
	case <-cleaned:
	case <-timer.C:
		return errors.New("helper handler cleanup exceeded shutdown deadline; inspect owned runtime journal")
	}
	if errors.Is(err, http.ErrServerClosed) || ctx.Err() != nil {
		return nil
	}
	return err
}

// The helper configuration and backend are immutable for its lifetime. A helper
// systemd restart normally recreates the delegated cgroup identity. Capabilities
// remain scheduling metadata; the backend rechecks support before execution.
// Advertise only after fleet initialization succeeds; the same observer feeds
// the public generation endpoint and runtime authorization.
func fleetProfileGeneration(observe generationOperation) generationOperation {
	return func(ctx context.Context) (hostruntime.GenerationObservation, error) {
		g, e := observe(ctx)
		if e != nil {
			return hostruntime.GenerationObservation{}, e
		}
		if !g.Valid() {
			return hostruntime.GenerationObservation{}, hostruntime.ErrRecoveryRequired
		}
		g.RuntimeProfiles = []string{g.Generation.EffectiveRuntimeProfile().SHA256()}
		return g, nil
	}
}

// Only fresh authority and qualification use the envelope. Historical lookup,
// stop, drain, release and fence paths retain their existing recovery contracts.
func resourceContext(ctx context.Context, c Config) context.Context {
	if c.ResourcePolicy == nil {
		return ctx
	}
	return hostruntime.WithResourceEnvelope(ctx, *c.ResourcePolicy, *c.RuntimeCapacity, c.QualificationReserve)
}

// helperRequestContext returns the correlation context of one helper
// request: a valid operation header and the request's span. The listener
// admits only the node agent's UID (credentialListener), so an inbound
// traceparent comes from an authenticated Shapebox caller and is
// continued when well formed; a caller that sends none (a REV_S3 node agent)
// gets a fresh root span and an otherwise unchanged request. Nothing here is
// written to a response.
func helperRequestContext(r *http.Request) context.Context {
	return telemetry.ContinueTrace(telemetry.FromRequest(r), r.Header, true)
}
