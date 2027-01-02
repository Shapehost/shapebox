// control-plane serves the initial authenticated project dashboard.
package main

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/cprecovery"
	"github.com/shapehost/shapebox/internal/desktoprelay"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/filestreamrelay"
	"github.com/shapehost/shapebox/internal/httpapi"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/metrics"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/operations"
	"github.com/shapehost/shapebox/internal/previewgateway"
	"github.com/shapehost/shapebox/internal/previeworigin"
	"github.com/shapehost/shapebox/internal/previewrelay"
	"github.com/shapehost/shapebox/internal/rebootpeer"
	"github.com/shapehost/shapebox/internal/securityepoch"
	"github.com/shapehost/shapebox/internal/telemetry"
	"github.com/shapehost/shapebox/internal/terminalrelay"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "control plane failed:", err)
		os.Exit(1)
	}
}
func run() error {
	path := flag.String("config", "", "path to control-plane JSON configuration")
	historicalRecovery := flag.Bool("historical-recovery", false, "restrict API to historical checkpoint recovery and disable scheduled maintenance")
	fileStreamEnabled := flag.Bool("file-stream-relay", false, "enable bounded authenticated file streaming")
	var customerFile, customerDigest string
	var invalidCustomerFlag bool
	// Report only the fixed startup error, without echoing the supplied path or pin.
	once := func(dst *string) func(string) error {
		return func(value string) error {
			if *dst != "" || value == "" {
				invalidCustomerFlag = true
			} else {
				*dst = value
			}
			return nil
		}
	}
	flag.Func("customer-preview-review", "protected review file for one customer preview publication", once(&customerFile))
	flag.Func("customer-preview-sha256", "independently retained SHA-256 of the customer preview review", once(&customerDigest))
	previewEnabled := flag.Bool("preview", false, "enable private previews on a separate registered domain using the preview configuration block")
	desktopEnabled := flag.Bool("desktop-relay", false, "enable bounded authenticated desktop relay")
	terminalEnabled := flag.Bool("terminal-relay", false, "enable bounded authenticated terminal relay")
	observerRequested := false
	flag.Func("upgrade-observer-fd", "receive one independent upgrade observation on inherited socket 3", func(value string) error {
		if observerRequested || value != "3" {
			return errors.New("expected a single descriptor 3")
		}
		observerRequested = true
		return nil
	})
	var recovery recoveryObserverFlags
	recovery.register(flag.CommandLine)
	flag.Parse()
	if !recovery.valid(observerRequested, *historicalRecovery) {
		return errRebootObserver
	}
	if *path == "" || flag.NArg() != 0 {
		return errors.New("use --config with a configuration file")
	}
	var recoveryPeer *rebootpeer.Peer
	if recovery.requested {
		var err error
		recoveryPeer, err = recovery.inherit()
		if err != nil {
			return errRebootObserver
		}
		defer func() {
			if recoveryPeer != nil {
				recoveryPeer.Close()
			}
		}()
	}
	var observer *net.UnixConn
	if observerRequested {
		if *historicalRecovery {
			return errors.New("upgrade observation unavailable in historical recovery")
		}
		var err error
		observer, err = inheritedUpgradeObserver(os.NewFile(3, "upgrade observer"))
		if err != nil {
			return err
		}
		defer observer.Close()
	}
	customerRequested := customerFile != "" || customerDigest != ""
	if invalidCustomerFlag || customerRequested && (*previewEnabled || customerFile == "" || customerDigest == "") {
		return errCustomerStartup
	}
	if err := validateHistoricalRecoveryFlags(*historicalRecovery, *fileStreamEnabled, *previewEnabled || customerRequested, *desktopEnabled, *terminalEnabled); err != nil {
		return err
	}
	if err := telemetry.ConfigureLogging("control-plane", os.Stderr); err != nil {
		return err
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return config.RedactLoadError(err, "invalid configuration")
	}
	if recoveryPeer != nil && (!cfg.RoleSplit() || cfg.DevLoopback) {
		return errRebootObserver
	}
	review, err := loadCustomerReview(cfg, customerFile, customerDigest)
	if err != nil {
		return err
	}
	secret, err := config.ReadSecret(cfg.DatabaseURLFile)
	if err != nil {
		return errors.New("cannot read protected database configuration")
	}
	db, err := sql.Open("pgx", strings.TrimSpace(string(secret)))
	if err != nil {
		return errors.New("invalid database configuration")
	}
	defer db.Close()
	db.SetMaxOpenConns(16)
	db.SetMaxIdleConns(4)
	db.SetConnMaxLifetime(30 * time.Minute)
	var restored *cprecovery.Receipt
	if cfg.RecoveryReceiptFile != "" {
		receipt, e := cprecovery.LoadConfiguredReceipt(cfg)
		if e != nil {
			return errors.New("restored installation receipt is missing, incomplete or does not match configuration")
		}
		restored = &receipt
	}
	// INS-41: wait a bounded time for a database that is still starting (for
	// example a co-located PostgreSQL after a host reset) before migrating.
	err = newDatabaseWaiter(db.PingContext, os.Stderr).wait(context.Background())
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	if err == nil && restored != nil {
		if restored.CheckDatabase(ctx, db) != nil {
			cancel()
			return errors.New("restored installation database does not match its receipt")
		}
	}
	if err != nil {
		cancel()
		return errors.New("database initialization failed")
	}
	// REL-05 A3: the floor check runs in the migration transaction. A start
	// below the floor is logged, not refused (report only). With the SEC-07
	// role split the control plane does not migrate (shapebox db migrate does)
	// and checks its runtime role instead.
	floor, err := prepareDatabase(ctx, cfg, db, securityepoch.Current, os.Stderr)
	var recorder audit.Recorder
	if err == nil {
		recorder, err = auditRecorder(ctx, cfg, db)
	}
	cancel()
	if err != nil {
		return databaseStartError(err)
	}
	if m := floor.Message(); m != "" {
		fmt.Fprintln(os.Stderr, m)
	}
	// SEC-07: the audit chain head lock timeout (zero sets none, Q11) and
	// the schema of the audit tables (SEC-91).
	audit.Configure(recorder)
	var nodeStore *enrollment.Store
	var nodeRoots *x509.CertPool
	var nodeSigningPublic string
	var nodeCAPEM []byte
	var nodeIssuer *nodepki.Issuer
	var nodeTrust *nodepki.TrustSet
	var nodeVerifyOnlyPEMs [][]byte
	var nodeCAPhase string
	if cfg.NodeCACertFile != "" {
		caPEM, readErr := os.ReadFile(cfg.NodeCACertFile)
		if readErr != nil || len(caPEM) > 16384 {
			return errors.New("invalid node CA certificate")
		}
		nodeCAPEM = caPEM
		keyPEM, readErr := config.ReadSecret(cfg.NodeCAKeyFile)
		if readErr != nil {
			return errors.New("invalid protected node CA key")
		}
		issuer, loadErr := nodepki.LoadIssuer(caPEM, keyPEM)
		if loadErr != nil {
			return errors.New("invalid node issuer")
		}
		if nodeSigner, e := executiongrant.NewSigner(keyPEM); e == nil {
			nodeSigningPublic = nodeSigner.PublicKey()
		}
		nodeIssuer = issuer
		if nodeTrust, nodeVerifyOnlyPEMs, err = loadNodeCATrust(issuer, cfg.NodeCAVerifyCertFiles); err != nil {
			return err
		}
		nodeStore = enrollment.NewStore(db, nodeTrust.Issuer())
		nodeRoots = nodeTrust.Pool()
		rotationCtx, cancelRotation := context.WithTimeout(context.Background(), 30*time.Second)
		rotationTrust, phase, e := nodeCARotationStartup(rotationCtx, db, nodeTrust)
		cancelRotation()
		if e != nil {
			return e
		}
		nodeStore.SetNodeCATrust(rotationTrust)
		nodeCAPhase = phase
	}
	var executionSigner *executiongrant.Signer
	if cfg.ExecutionSigningKeyFile != "" {
		executionSigner, err = executiongrant.LoadSigner(cfg.ExecutionSigningKeyFile)
		if err != nil {
			return errors.New("invalid protected execution signing key")
		}
		if executionSigner.PublicKey() == nodeSigningPublic || verifyOnlyCASharesKey(nodeTrust, executionSigner.PublicKey()) {
			return errors.New("execution signing key must not reuse node CA key")
		}
	}
	signerPublic := ""
	if executionSigner != nil {
		signerPublic = executionSigner.PublicKey()
	}
	retiredExecutionKeys, err := restoredAuthority(restored, nodeCAPEM, nodeVerifyOnlyPEMs, signerPublic, cfg.ExecutionRetiredPublicKeys)
	if err != nil {
		return err
	}
	executionKeyID := ""
	if executionSigner != nil {
		executionKeyID = executionSigner.KeyID()
	}
	authority := newAuthorityState(nodeIssuer, nodeCAPEM, executionKeyID, restored)
	if nodeStore != nil {
		nodeStore.SetAuthorityRotationDue(authority.rotationDue)
	}
	relayCtx, cancelRelay := context.WithCancel(context.Background())
	defer cancelRelay()
	var broker *terminalrelay.Broker
	if *terminalEnabled {
		broker = terminalrelay.New(relayCtx)
		defer broker.Close()
	}
	machineStore, err := machines.NewStoreWithExecutionKeys(db, executionSigner, retiredExecutionKeys)
	if err != nil {
		return errors.New("invalid retired execution verification keys")
	}
	if err = machineStore.SetSessionRecordRetention(time.Duration(cfg.SessionRecordRetentionSeconds) * time.Second); err != nil {
		return errors.New("session record retention is invalid")
	}
	if err = machineStore.SetPublicationCollectorHolders(cfg.PublicationCollectorHolders); err != nil {
		return errors.New("invalid publication collector holders mode")
	}
	machineStore.SetCheckpointSuspendAbort(cfg.CheckpointSuspendAbort)
	if err = machineStore.SetExecJobMaxRuntime(time.Duration(cfg.ExecJobMaxRuntimeSeconds) * time.Second); err != nil {
		return errors.New("invalid exec job maximum runtime")
	}
	var damage checkpoint.DamagePolicy
	if d := cfg.CheckpointDamage; d != nil {
		damage = checkpoint.DamagePolicy{OperatorDisposalMinAgeSeconds: d.OperatorDisposalMinAgeSeconds, ForensicHoldSeconds: d.ForensicHoldSeconds, OperatorPlanExpirySeconds: d.OperatorPlanExpirySeconds, RecordRetentionSeconds: d.RecordRetentionSeconds, D5Diagnoses: d.D5Diagnoses, D5SpacingSeconds: d.D5SpacingSeconds}
	}
	if err = machineStore.SetCheckpointDamagePolicy(damage); err != nil {
		return errors.New("invalid checkpoint damage periods")
	}
	var handler http.Handler
	if nodeStore != nil {
		handler, err = httpapi.NewWithMachines(auth.NewService(db), cfg, nodeStore, machineStore)
	} else {
		handler, err = httpapi.NewWithMachines(auth.NewService(db), cfg, nil, machineStore)
	}
	if *terminalEnabled && err == nil {
		handler, err = httpapi.NewWithTerminalRelay(auth.NewService(db), cfg, nodeStore, machineStore, broker, relayCtx)
	}
	if *fileStreamEnabled && (executionSigner == nil || nodeStore == nil || nodeRoots == nil) {
		return errors.New("file stream relay requires enrolled node TLS and execution signing authority")
	}
	if *fileStreamEnabled && err == nil {
		err = httpapi.EnableFileStreamRelay(handler, filestreamrelay.New(relayCtx), relayCtx)
	}
	if *desktopEnabled && (executionSigner == nil || nodeStore == nil || nodeRoots == nil) {
		return errors.New("desktop relay requires enrolled node TLS and execution signing authority")
	}
	if *desktopEnabled && err == nil {
		err = httpapi.EnableDesktopRelay(handler, desktoprelay.New(relayCtx), relayCtx)
	}
	if err != nil {
		return errors.New("invalid HTTP configuration")
	}
	rawDashboard := handler
	var previewServer *http.Server
	var previewPolicy previeworigin.Policy
	if *previewEnabled {
		if cfg.Preview == nil || executionSigner == nil || nodeStore == nil || nodeRoots == nil || cfg.DevLoopback {
			return errors.New("preview requires explicit isolated TLS configuration and node authority")
		}
		policy, e := previeworigin.New(cfg.ExternalOrigin, cfg.Preview.BaseOrigin)
		if e != nil {
			return errors.New("invalid preview origin policy")
		}
		previewBroker := previewrelay.NewShared(relayCtx, cfg.StreamShares())
		if e = httpapi.EnablePreviewRelay(handler, previewBroker, relayCtx, &policy); e != nil {
			return e
		}
		gateway, e := previewgateway.New(relayCtx, policy, machineStore, previewBroker, cfg.StreamShares(), cfg.RequestLimits().Preview)
		if e != nil {
			return errors.New("preview gateway initialization failed")
		}
		previewPolicy = policy
		// TLSConfig is set once the dashboard certificate is loaded.
		previewServer = &http.Server{Addr: cfg.Preview.Listen, Handler: gateway, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16384}
	}
	if *historicalRecovery {
		handler = historicalRecoveryHandler(handler)
	}
	var observability *controlPlaneMetrics
	if cfg.Metrics != nil {
		if observability, err = newControlPlaneMetrics(); err != nil {
			return errors.New("metrics initialization failed")
		}
		handler = observability.http.Wrap(handler)
		observability.setOutboxAlertTableBytes(cfg.OutboxAlertTableBytes)
	}
	reportAuthority(os.Stderr, observability, authority, time.Now())
	if observability != nil && nodeStore != nil {
		observability.authority.setRotationPhase(nodeCAPhase)
		nodeStore.OnNodeCARotationPhase(observability.authority.setRotationPhase)
	}
	handler = correlate(handler)
	server := &http.Server{Addr: cfg.Listen, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16384, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13}}
	if nodeRoots != nil {
		server.TLSConfig.ClientCAs = nodeRoots
		server.TLSConfig.ClientAuth = tls.VerifyClientCertIfGiven
	}
	// Load certificates before opening a listener; never downgrade TLS on error.
	var dashboardCert *tls.Certificate
	if !cfg.DevLoopback {
		key, err := config.ReadSecret(cfg.TLSKeyFile)
		if err != nil {
			return errors.New("cannot read protected TLS key")
		}
		certFile, err := os.Open(cfg.TLSCertFile)
		if err != nil {
			return errors.New("cannot read TLS certificate")
		}
		certPEM, err := io.ReadAll(io.LimitReader(certFile, 65537))
		certFile.Close()
		if err != nil || len(certPEM) > 65536 {
			return errors.New("cannot read TLS certificate")
		}
		cert, err := tls.X509KeyPair(certPEM, key)
		if err != nil {
			return errors.New("TLS initialization failed")
		}
		server.TLSConfig.Certificates = []tls.Certificate{cert}
		dashboardCert = &cert
	}
	var customer *httpapi.CustomerPublication
	if review != nil {
		if executionSigner == nil || nodeStore == nil || nodeRoots == nil || cfg.DevLoopback {
			return errCustomerStartup
		}
		customer, err = review.prepare(relayCtx, rawDashboard, machineStore, dashboardCert, cfg.RequestLimits().Preview, observability, net.Listen)
		if err != nil {
			return err
		}
		defer customer.Close()
	}
	var previewCerts *previewgateway.Certificates
	if previewServer != nil {
		if previewCerts, err = newPreviewCertificates(*cfg.Preview, previewPolicy, dashboardCert, time.Now, os.Stderr); err != nil {
			return err
		}
		previewServer.TLSConfig = previewgateway.TLSConfig(previewPolicy, previewCerts)
	}
	reportPreviewCertificate(os.Stderr, observability, previewCerts, time.Now())
	listener, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return errors.New("listener initialization failed")
	}
	defer listener.Close()
	var previewListener net.Listener
	if previewServer != nil {
		previewListener, err = net.Listen("tcp", cfg.Preview.Listen)
		if err != nil {
			return errors.New("preview listener initialization failed")
		}
		defer previewListener.Close()
		defer previewServer.Close()
	}
	// The metrics listener is plain HTTP without authentication; configuration
	// restricts it to loopback unless an operator explicitly opts out.
	var metricsServer *http.Server
	var metricsListener net.Listener
	if observability != nil {
		metricsListener, err = net.Listen("tcp", cfg.Metrics.Listen)
		if err != nil {
			return errors.New("metrics listener initialization failed")
		}
		defer metricsListener.Close()
		metricsServer = metrics.NewServer(observability.registry)
		defer metricsServer.Close()
	}
	defer server.Close()
	stopCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if recoveryPeer != nil {
		if nodeStore == nil || nodeRoots == nil || executionSigner == nil || dashboardCert == nil {
			return errRebootObserver
		}
		stopRecovery := recovery.start(stopCtx, db, recoveryPeer)
		recoveryPeer = nil // the observation goroutine now owns it
		defer stopRecovery()
	}
	if observer != nil {
		if cfg.DevLoopback || nodeStore == nil || nodeRoots == nil || executionSigner == nil || dashboardCert == nil {
			return errors.New("upgrade observation requires node authority and dashboard TLS")
		}
		stopObserver, err := httpapi.StartUpgradeObserver(stopCtx, rawDashboard, observer)
		if err != nil {
			return errors.New("upgrade observation unavailable")
		}
		defer stopObserver()
		stopInspection, err := startInstalledReportInspection(stopCtx, rawDashboard, observer)
		if err != nil {
			return errors.New("installed report inspection unavailable")
		}
		defer stopInspection()
	}
	stopMaintenance := startControlPlaneMaintenance(stopCtx, *historicalRecovery, func(ctx context.Context) {
		maintainExecPrivacy(ctx, machineStore, observability.observeLoop)
	})
	defer stopMaintenance()
	stopPruning := startOutboxPruning(stopCtx, *historicalRecovery,
		time.Duration(cfg.OutboxRuntimeObservationRetentionSeconds)*time.Second,
		operations.Store{DB: db}.PruneRuntimeEvents, observability)
	defer stopPruning()
	if previewCerts != nil {
		// The preview certificate is re-read every minute (SEC-74), also in
		// historical recovery mode: it changes no state.
		stopReload := startControlPlaneMaintenance(stopCtx, false, func(ctx context.Context) { previewCerts.Run(ctx, previewgateway.CertificateReloadInterval) })
		defer stopReload()
	}
	if observability != nil {
		// Read-only aggregate refresh also runs in historical recovery mode.
		stopRefresh := startControlPlaneMaintenance(stopCtx, false, func(ctx context.Context) { observability.refresh(ctx, machineStore) })
		defer stopRefresh()
	}
	// A customer window ending must not stop dashboard or metrics traffic.
	if customer != nil {
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			serveCustomer(customer, observability, os.Stderr)
		}()
		defer func() {
			customer.Close()
			<-stopped
		}()
	}
	done := make(chan error, 3)
	serving := 1
	if previewServer != nil {
		serving++
		go func() { done <- previewServer.ServeTLS(previewListener, "", "") }()
	}
	if metricsServer != nil {
		serving++
		go func() { done <- metricsServer.Serve(metricsListener) }()
	}
	go func() {
		if cfg.DevLoopback {
			done <- server.Serve(listener)
		} else {
			done <- server.ServeTLS(listener, "", "")
		}
	}()
	fmt.Fprintln(os.Stdout, "Shapebox control plane is serving")
	var serveErr error
	select {
	case serveErr = <-done:
		serving--
	case <-stopCtx.Done():
	}
	cancelRelay()
	if broker != nil {
		broker.Close()
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if previewServer != nil {
		if e := previewServer.Shutdown(shutdown); e != nil {
			previewServer.Close()
			serveErr = e
		}
	}
	if metricsServer != nil {
		if e := metricsServer.Shutdown(shutdown); e != nil {
			metricsServer.Close()
			serveErr = e
		}
	}
	if e := server.Shutdown(shutdown); e != nil {
		server.Close()
		serveErr = e
	}
	for ; serving > 0; serving-- {
		if e := <-done; e != nil && !errors.Is(e, http.ErrServerClosed) {
			serveErr = e
		}
	}
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		return errors.New("HTTP service stopped or shutdown failed")
	}
	return nil
}

// Retrieval expiry is enforced by the store independently of this bounded
// physical cleanup loop. Do not log database errors containing private values.
func maintainExecPrivacy(ctx context.Context, store *machines.Store, observe func(loop string, start time.Time, failed bool)) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		start := time.Now()
		batch, cancel := context.WithTimeout(ctx, 5*time.Second)
		_, err := store.PurgeExecPrivate(batch, 256)
		cancel()
		observe("exec_private_purge", start, err != nil && ctx.Err() == nil)
		if err != nil && ctx.Err() == nil {
			fmt.Fprintln(os.Stderr, "Private execution cleanup deferred")
		}
		start = time.Now()
		jobBatch, jobCancel := context.WithTimeout(ctx, 5*time.Second)
		_, jobErr := store.PurgeExecJobPrivate(jobBatch, 256)
		jobCancel()
		observe("exec_job_private_purge", start, jobErr != nil && ctx.Err() == nil)
		if jobErr != nil && ctx.Err() == nil {
			fmt.Fprintln(os.Stderr, "Private execution job cleanup deferred")
		}
		start = time.Now()
		fileBatch, fileCancel := context.WithTimeout(ctx, 5*time.Second)
		_, fileErr := store.PurgeFilePrivate(fileBatch, 256)
		fileCancel()
		observe("file_private_purge", start, fileErr != nil && ctx.Err() == nil)
		if fileErr != nil && ctx.Err() == nil {
			fmt.Fprintln(os.Stderr, "Private file cleanup deferred")
		}
		start = time.Now()
		idleBatch, idleCancel := context.WithTimeout(ctx, 5*time.Second)
		idleErr := store.ReconcileIdle(idleBatch)
		idleCancel()
		observe("idle_reconcile", start, idleErr != nil && ctx.Err() == nil)
		if idleErr != nil && ctx.Err() == nil {
			fmt.Fprintln(os.Stderr, "Idle reconciliation deferred")
		}
		start = time.Now()
		expiryBatch, expiryCancel := context.WithTimeout(ctx, 5*time.Second)
		_, expiryErr := store.ExpireUpgrades(expiryBatch)
		expiryCancel()
		observe("upgrade_expiry", start, expiryErr != nil && ctx.Err() == nil)
		if expiryErr != nil && ctx.Err() == nil {
			fmt.Fprintln(os.Stderr, "Upgrade expiry recording deferred")
		}
		// BRW-05: end deleted machines' records and prune ended ones past
		// the retention window into tombstones.
		start = time.Now()
		retainBatch, retainCancel := context.WithTimeout(ctx, 5*time.Second)
		_, retainErr := store.RetainSessionRecords(retainBatch, 256)
		retainCancel()
		observe("session_record_retention", start, retainErr != nil && ctx.Err() == nil)
		if retainErr != nil && ctx.Err() == nil {
			fmt.Fprintln(os.Stderr, "Session record retention deferred")
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// restoredAuthority is the startup gate on a restored installation's
// authority keys. The loaded keys must be the ones its receipt names and,
// after a fenced restore, not the source installation's (OPS-05 K1). It
// returns the verification-only execution keys to load: after a fenced
// restore the source execution key is added, unless the restore was made
// because of its compromise, when listing it refuses startup.
func restoredAuthority(restored *cprecovery.Receipt, nodeCAPEM []byte, nodeVerifyOnlyPEMs [][]byte, signerPublic string, configured []string) ([]string, error) {
	if restored == nil {
		return configured, nil
	}
	if restored.CheckKeySet(nodeCAPEM, nodeVerifyOnlyPEMs, signerPublic) != nil {
		return nil, errors.New("restored installation keys are missing, do not match the restored metadata, or are the source installation's keys")
	}
	retired, err := restored.ExecutionRetiredKeys(configured)
	if err != nil {
		return nil, errors.New("restored installation retired execution keys conflict with the restore receipt")
	}
	return retired, nil
}

// Both TLS configurations are loaded before either listener is opened.
// loadPreviewTLS is the startup load; the reload (SEC-74) runs the same
// readPreviewTLS and checkPreviewTLS, so a renewed pair passes every check a
// startup would apply.
func loadPreviewTLS(p config.PreviewConfig, policy previeworigin.Policy, dashboard *tls.Certificate) (tls.Certificate, error) {
	raw, key, e := readPreviewTLS(p)
	if e != nil {
		return tls.Certificate{}, e
	}
	return checkPreviewTLS(p, policy, dashboard, raw, key)
}

// newPreviewCertificates loads the preview pair and reloads it through the
// same read and check as startup (SEC-74).
func newPreviewCertificates(p config.PreviewConfig, policy previeworigin.Policy, dashboard *tls.Certificate, now func() time.Time, log io.Writer) (*previewgateway.Certificates, error) {
	return previewgateway.NewCertificates(func() ([]byte, []byte, error) { return readPreviewTLS(p) }, func(certPEM, key []byte) (tls.Certificate, error) {
		return checkPreviewTLS(p, policy, dashboard, certPEM, key)
	}, now, log)
}

// readPreviewTLS reads the protected key and the bounded certificate file.
func readPreviewTLS(p config.PreviewConfig) (certPEM, key []byte, err error) {
	key, e := config.ReadSecret(p.TLSKeyFile)
	if e != nil {
		return nil, nil, errors.New("cannot read protected preview TLS key")
	}
	// O_NONBLOCK and a regular-file check on the opened descriptor: a FIFO
	// or device at the path must not block the read. At startup that hung
	// before the listener opened; on reload it would wedge the reload loop
	// silently, with reload_failing still 0, and hold up shutdown (SEC-74).
	f, e := os.OpenFile(p.TLSCertFile, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, nil, errors.New("cannot read preview TLS certificate")
	}
	defer f.Close()
	if st, e := f.Stat(); e != nil || !st.Mode().IsRegular() {
		return nil, nil, errors.New("cannot read preview TLS certificate")
	}
	raw, e := io.ReadAll(io.LimitReader(f, 65537))
	if e != nil || len(raw) > 65536 {
		return nil, nil, errors.New("invalid preview TLS certificate")
	}
	return raw, key, nil
}

// checkPreviewTLS applies every preview certificate check: the key matches
// the certificate, the certificate carries the route wildcard, it does not
// reach the dashboard's site, and its key is not the dashboard's (SEC-08).
// dashboard is the dashboard's certificate, nil when none.
func checkPreviewTLS(p config.PreviewConfig, policy previeworigin.Policy, dashboard *tls.Certificate, raw, key []byte) (tls.Certificate, error) {
	var empty tls.Certificate
	cert, e := tls.X509KeyPair(raw, key)
	if e != nil {
		return empty, errors.New("preview TLS initialization failed")
	}
	leaf, e := x509.ParseCertificate(cert.Certificate[0])
	u, ue := url.Parse(p.BaseOrigin)
	if e != nil || ue != nil || leaf.VerifyHostname("probe."+u.Hostname()) != nil {
		return empty, errors.New("preview certificate does not cover route hosts")
	}
	// A single probe SAN does not cover the independently generated route hosts.
	wildcard := "*." + u.Hostname()
	covered := false
	for _, name := range leaf.DNSNames {
		if name == wildcard {
			covered = true
			break
		}
	}
	if !covered {
		return empty, errors.New("preview certificate does not cover route hosts")
	}
	// The preview key serves tenant-controlled content; its certificate must
	// not also authenticate the dashboard or its registrable domain (SEC-08).
	if policy.CheckCertificateNames(leaf.DNSNames, leaf.VerifyHostname) != nil {
		return empty, errors.New("preview certificate also covers the dashboard site")
	}
	// Configuration refuses the dashboard's key path; the files behind the
	// preview paths can change on reload, so the key itself must differ too.
	if dashboard != nil {
		if e := previewKeySeparate(cert, *dashboard); e != nil {
			return empty, e
		}
	}
	cert.Leaf = leaf
	return cert, nil
}

// previewKeySeparate refuses a preview certificate whose key is the
// dashboard's, whatever the file paths: a copy, hard link or other path to
// the dashboard key passes the configuration's path comparison (SEC-08,
// SEC-72).
func previewKeySeparate(preview, dashboard tls.Certificate) error {
	refused := errors.New("preview TLS key must be separate from the dashboard's")
	if len(preview.Certificate) == 0 || len(dashboard.Certificate) == 0 {
		return refused
	}
	p, pe := x509.ParseCertificate(preview.Certificate[0])
	d, de := x509.ParseCertificate(dashboard.Certificate[0])
	if pe != nil || de != nil {
		return refused
	}
	key, ok := p.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || key.Equal(d.PublicKey) {
		return refused
	}
	return nil
}
