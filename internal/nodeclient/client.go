// Package nodeclient maintains one local enrollment identity and outbound TLS
// heartbeat sequence. It does not install a host or mark it schedulable.
package nodeclient

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/hoststack"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/snapshotstore"
	"github.com/shapehost/shapebox/internal/telemetry"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/shapehost/shapebox/internal/metrics"
	"github.com/shapehost/shapebox/internal/nodepki"
)

type Config struct {
	ExpectedNodeID            string `json:"expected_node_id,omitempty"`
	PublicationReconciliation bool   `json:"publication_reconciliation,omitempty"`
	PublicationBackendFile    string `json:"publication_backend_file,omitempty"`
	FileStreamRelay           bool   `json:"file_stream_relay,omitempty"`
	PreviewRelay              bool   `json:"preview_relay,omitempty"`
	DesktopRelay              bool   `json:"desktop_relay,omitempty"`
	TerminalRelay             bool   `json:"terminal_relay,omitempty"`
	FileReconciliation        bool   `json:"file_reconciliation,omitempty"`
	ExecReconciliation        bool   `json:"exec_reconciliation,omitempty"`
	LifecycleReconciliation   bool   `json:"lifecycle_reconciliation,omitempty"`
	RuntimeReconciliation     bool   `json:"runtime_reconciliation,omitempty"`
	AutoQualification         bool   `json:"auto_qualification,omitempty"`
	HelperSocket              string `json:"helper_socket,omitempty"`
	ServerURL                 string `json:"server_url"`
	ServerCAFile              string `json:"server_ca_file"`
	NodeCAFile                string `json:"node_ca_file"`
	TicketFile                string `json:"ticket_file"`
	StateDirectory            string `json:"state_directory"`
	// PublicationBucketCheck reads the destination bucket's versioning and
	// object-lock configuration at start and hourly, exporting the result as
	// shapebox_node_publication_bucket_protection (SEC-04). Off by default:
	// it needs s3:GetBucketVersioning and s3:GetBucketObjectLockConfiguration.
	PublicationBucketCheck bool `json:"publication_bucket_check,omitempty"`
	// RequireBucketVersioning refuses to start `run` unless the provider
	// confirms versioning is enabled on the destination bucket (implies
	// PublicationBucketCheck). Off by default: whether versioning is required
	// is a human decision about the object-store provider (D-05).
	RequireBucketVersioning bool `json:"require_bucket_versioning,omitempty"`
	// MetricsListen optionally enables a loopback-only, unauthenticated
	// Prometheus listener for `run`. Non-loopback addresses are rejected.
	MetricsListen string `json:"metrics_listen,omitempty"`
	// MetricsFilesystems optionally names extra filesystems whose headroom is
	// exported, keyed by a closed volume name (MetricsVolumes). Paths are
	// never label values. The state directory is always monitored.
	MetricsFilesystems map[string]string `json:"metrics_filesystems,omitempty"`
	// RelayProjectPercent caps one project's active desktop, file-stream and
	// preview relay streams at this percentage of each relay connection's
	// stream bound, rounded down but at least one (relay_shares.go). Zero
	// selects DefaultRelayProjectPercent; 100 lets one project use the whole
	// bound, as before.
	RelayProjectPercent int `json:"relay_project_percent,omitempty"`
}

// MetricsVolumes are the configurable filesystem volume names.
var MetricsVolumes = []string{"runtime", "checkpoint", "snapshot", "publication", "scratch"}

type state struct {
	Qualification  *qualificationProgress `json:"qualification,omitempty"`
	Pending        *pendingRotation       `json:"pending_rotation,omitempty"`
	KeyPEM         []byte                 `json:"key_pem"`
	CSRPEM         []byte                 `json:"csr_pem"`
	CertificatePEM []byte                 `json:"certificate_pem"`
	NodeID         string                 `json:"node_id"`
	Sequence       int64                  `json:"sequence"`
	ServerURL      string                 `json:"server_url"`
	ServerCAHash   string                 `json:"server_ca_sha256"`
	NodeCAHash     string                 `json:"node_ca_sha256"`
}
type Client struct {
	rollbackSelected              bool            // guarded by mu, consumed before dialing the installer
	rollbackHold                  *rollbackHold   // guarded by heartbeatMu, only during a controlled source restart
	restartSource                 *restartSource  // immutable after installed service startup
	terminalSource                *terminalSource // guarded by mu, installed service only
	serviceUpgradePending         bool            // guarded by mu, consumed before the startup exchange
	qualificationProvenanceLookup QualificationProvenanceLookup
	qualificationProvenanceBind   QualificationProvenanceBind

	publicationTransfer       publicationTransferGate
	publicationRestoreMu      sync.Mutex
	publicationRestoreRuntime PublicationRestoreRuntime
	// publicationRestoreFailures and publicationRestoreClock are guarded by
	// publicationRestoreMu; the clock is a test seam (nil in production).
	publicationRestoreFailures map[string]*publicationRestoreFailureRecord
	publicationRestoreClock    func() time.Time
	publicationMu              sync.Mutex
	publicationBackend         publicationBackendSettings
	publicationMultipartCursor snapshotstore.MultipartCursor // guarded by publicationMu
	publicationMultipartSweep  time.Time                     // guarded by publicationMu
	// publicationRetireRefused remembers, per publication, when the control
	// plane last refused to retire its journal record (guarded by
	// publicationMu). It only spaces out retries; it is never authority.
	publicationRetireRefused map[string]time.Time
	// publicationPublishFailures spaces out byte publication retries per
	// publication (SNP-57); publicationPublishClock is a test seam (nil in
	// production). Both are guarded by publicationMu and never authority.
	publicationPublishFailures map[string]*publicationPublishFailureRecord
	// In-memory scan position under publicationMu. Never evidence of completion.
	publicationProbeAfter   string
	publicationPublishClock func() time.Time
	// publicationJournalObserved is the journal size and the number of
	// records whose retirement the control plane refused within the retry
	// interval, as of the last publication poll (nil before it). It is read
	// lock-free by metrics, because publicationMu is held for a whole export.
	publicationJournalObserved atomic.Pointer[publicationJournalObservation]
	publicationWorkers         atomic.Int64
	publicationStorageFull     atomic.Uint64
	// publicationJournalFault is a test seam called at each durable boundary
	// of journal retirement; nil in production.
	publicationJournalFault func(point, publicationID string) error
	publicationRuntime      PublicationRuntime
	checkpointMu            sync.Mutex
	checkpointRuntime       CheckpointRuntime
	snapshotMu              sync.Mutex
	// Scheduling hints guarded by snapshotMu. The inbox alone is durable.
	snapshotSeekIndependent bool
	snapshotRetryNext       string
	runtimeSnapshot         RuntimeSnapshot
	runtimeSnapshotLookup   RuntimeSnapshotLookup
	desktopHelpers          DesktopHelpers
	previewHelpers          PreviewHelpers
	fileStreamHelpers       FileStreamHelpers
	runtimePTY              RuntimePTY
	runtimePTYDiscovery     RuntimePTYDiscovery
	fileMu                  sync.Mutex
	runtimeFile             RuntimeFile
	execMu                  sync.Mutex
	execJobMu               sync.Mutex
	runtimeExecJob          RuntimeExecJob
	runtimeExecRetirement   RuntimeExecRetirement
	runtimeExec             RuntimeExec
	lifecycleCursor         string
	lifecyclePriorityCursor string
	damageRecoveryMu        sync.Mutex
	damageRecoveryCursor    string           // damageRecoveryMu
	damageStopCursor        string           // lifecycleMu
	damageStopQueue         []damageStopHint // lifecycleMu
	damageStartupCursor     string           // lifecycleMu
	runtimeAuthorizedStop   RuntimeAuthorizedStop
	runtimeDamageStop       damageStopHelper
	runtimeDamageStartup    damageStartupHelper
	damageLookupCursor      string // lifecycleMu
	runtimeLookup           RuntimeLookup
	runtimeDelete           RuntimeDelete
	runtimeStart            RuntimeStart
	runtimeInspect          RuntimeOperation
	runtimeStop             RuntimeOperation
	generationProbe         GenerationProbe
	// hostStack is the last CKP-22 host-stack evaluation (nil before the
	// first heartbeat). It is read lock-free by the resume gate.
	hostStack               atomic.Pointer[hoststack.Status]
	qualificationSmoke      QualificationSmoke
	qualificationLookup     QualificationLookup
	qualificationFence      QualificationFence
	qualificationAllowRetry QualificationAllowRetryObserver
	helperProbe             HelperProbe
	// vmmExits remembers each operation's last dead-VMM report (INS-40),
	// guarded by lifecycleMu; it only suppresses repeats.
	vmmExits       map[string]vmmExitAttempt
	observeVMMExit func(string)
	// desiredSuspendedRunning rate-limits the CKP-111 log of a runtime still
	// running under desired 'suspended', guarded by mu.
	desiredSuspendedRunning map[string]desiredSuspendedRunning

	// Lock hierarchy. Acquire top to bottom and never acquire a lock while
	// holding one listed below it. The worker locks above (publicationRestoreMu,
	// checkpointMu, snapshotMu, publicationMu, fileMu, execMu, execJobMu,
	// damageRecoveryMu) rank
	// above lifecycleMu: a worker may enter lifecycle bookkeeping (for example
	// prepareCheckpointResume) but lifecycle code never takes a worker lock.
	//
	//   lifecycleMu      serializes lifecycle commands (RuntimeCommand,
	//                    StopRuntime, DeleteRuntime, ReceiveCommand, ...)
	//                    and guards the durable command inbox and assignment
	//                    journals (stop, deletion, runtime-report records). It
	//                    may be held across helper and control-plane calls,
	//                    up to a 140 s runtime start.
	//   identityMu       serializes identity changes: enrollment, certificate
	//                    rotation, certificate recovery. Held across their
	//                    control-plane calls.
	//   heartbeatMu      keeps heartbeat sequences in order across the
	//                    whole heartbeat, including qualification.
	//   qualificationMu  serializes qualification renewal and explicit
	//                    recovery, so two renewals never overlap. Held across
	//                    the smoke microVM (up to 150 s).
	//   mu               guards state, lock, the hook fields, the cursors and
	//                    qualificationEpoch. Held only for memory access and
	//                    local writes (save's fsync, journal files); never
	//                    across network, helper or VM work. Work done
	//                    unlocked commits only if the state it started from is
	//                    unchanged (commitQualification, installRotation,
	//                    enroll); otherwise it returns errStateChanged.
	//   leaf locks       relays.mu and the per-relay stream locks.
	//
	// Relays, the relay identity watcher and the short worker snapshots take
	// only mu, so they never wait for lifecycle, identity, heartbeat or
	// qualification work. Per-request relay identity checks take no lock
	// (nodeIdentity).
	//
	// Hooks read under lifecycleMu are set under lifecycleMu and mu
	// (setLifecycleHook); every hook may be read under mu. lock is cleared only
	// by Close, which holds every lock above, so it may be read under any of
	// them. cfg, rootPEM and nodeCA do not change once work starts (tests adjust
	// cfg under mu before starting it).
	lifecycleMu     sync.Mutex
	identityMu      sync.Mutex
	heartbeatMu     sync.Mutex
	lastHeartbeat   heartbeatTiming // guarded by heartbeatMu
	qualificationMu sync.Mutex
	mu              sync.Mutex
	// epochOverride replaces securityepoch.Current in tests only. It is set before
	// any work starts and never changes.
	epochOverride *int
	// qualificationEpoch counts commits to state.Qualification (guarded by mu).
	qualificationEpoch uint64
	// qualificationUnusable remembers, for this process only, the challenge
	// whose smoke returned a receipt that could not be retained, so that the
	// automatic path does not invoke the helper for it again (guarded by
	// qualificationMu).
	qualificationUnusable *qualificationUnusableReceipt

	cfg             Config
	state           state
	rootPEM, nodeCA []byte
	// A replacement may have been renamed without a successful directory
	// sync. Guarded by mu. Only the matching installation can retry it.
	unconfirmed *identityInstall
	// trust is nodeCA parsed (OPS-05 K3), read once at open.
	trust           *nodepki.NodeTrust
	lock            *os.File
	stateRootAtOpen os.FileInfo

	checkpointRefusalObserver CheckpointRefusalObserver
	// checkpointDamageObserver is the CKP-10 S1 helper damage probe;
	// checkpointDamageProbedAt (lifecycleMu) spaces its CP requests.
	checkpointDamageObserver   CheckpointDamageObserver
	checkpointDamageProbedAt   map[string]time.Time
	checkpointRecoveryObserver CheckpointRecoveryObserver
	checkpointRecoveryCursor   string
	// suspendRecoveryObserver is the CKP-105 S2 helper probe;
	// suspendRecoveryProbedAt (checkpointMu) spaces its CP requests.
	suspendRecoveryObserver SuspendRecoveryObserver
	suspendRecoveryProbedAt map[string]time.Time
	// suspendResidueDisposer and suspendResidueLookup are the CKP-105 S5b
	// helper R4 residue disposal and its lookup.
	suspendResidueDisposer SuspendResidueDisposer
	suspendResidueLookup   SuspendResidueDisposalLookup

	relays relayHandoff

	// nodeIdentity mirrors state.NodeID for readers that must not wait for mu
	// (see terminalRelayCurrent). Every write of state.NodeID publishes it.
	nodeIdentity atomic.Pointer[string]

	// revoked is set (under mu) once the control plane answered a verified
	// revocation (revocation.go). It is never cleared: every later
	// identity-bearing connection, relays included, is refused locally.
	revoked bool
}

func LoadConfig(path string) (Config, error) {
	var c Config
	data, err := readNodeSecret(path)
	if err != nil {
		return c, err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err = d.Decode(&c); err != nil {
		return c, err
	}
	if d.Decode(&struct{}{}) != io.EOF {
		return c, errors.New("trailing configuration")
	}
	return c, c.Validate()
}
func (c Config) Validate() error {
	if c.ExpectedNodeID != "" {
		b, e := hex.DecodeString(c.ExpectedNodeID)
		if e != nil || len(b) != 16 || hex.EncodeToString(b) != c.ExpectedNodeID {
			return errors.New("invalid expected node identity")
		}
	}
	if c.PublicationBackendFile != "" && (!filepath.IsAbs(c.PublicationBackendFile) || filepath.Clean(c.PublicationBackendFile) != c.PublicationBackendFile) {
		return errors.New("invalid publication backend configuration path")
	}
	if c.PublicationReconciliation && (c.PublicationBackendFile == "" || !c.LifecycleReconciliation) {
		return errors.New("publication reconciliation requires explicit backend and lifecycle configuration")
	}
	if (c.PublicationBucketCheck || c.RequireBucketVersioning) && !c.PublicationReconciliation {
		return errors.New("publication_bucket_check and require_bucket_versioning require publication reconciliation")
	}
	if (c.AutoQualification || c.RuntimeReconciliation || c.LifecycleReconciliation || c.ExecReconciliation || c.FileReconciliation || c.TerminalRelay || c.DesktopRelay || c.PreviewRelay || c.FileStreamRelay || c.PublicationReconciliation) && c.HelperSocket == "" {
		return errors.New("automatic qualification or reconciliation requires helper socket")
	}
	if c.HelperSocket != "" && (!filepath.IsAbs(c.HelperSocket) || filepath.Clean(c.HelperSocket) != c.HelperSocket || len(c.HelperSocket) > 100) {
		return errors.New("invalid helper socket path")
	}
	if c.RelayProjectPercent < 0 || c.RelayProjectPercent > 100 {
		return errors.New("relay_project_percent must be between 1 and 100 (0 or absent selects the default)")
	}
	if c.MetricsListen != "" {
		if err := metrics.ValidateListen(c.MetricsListen, false); err != nil {
			return errors.New("metrics_listen must be a literal loopback host:port")
		}
	}
	if len(c.MetricsFilesystems) > 0 {
		if c.MetricsListen == "" {
			return errors.New("metrics_filesystems requires metrics_listen")
		}
		for name, p := range c.MetricsFilesystems {
			if !slices.Contains(MetricsVolumes, name) || !filepath.IsAbs(p) || filepath.Clean(p) != p || len(p) > 4096 {
				return errors.New("invalid metrics_filesystems entry")
			}
		}
	}
	u, err := url.Parse(c.ServerURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return errors.New("server_url must be an HTTPS origin")
	}
	for _, p := range []string{c.ServerCAFile, c.NodeCAFile, c.TicketFile, c.StateDirectory} {
		if !filepath.IsAbs(p) {
			return errors.New("node paths must be absolute")
		}
	}
	return nil
}
func Open(c Config) (*Client, error) { return openClient(c, false, nil, false) }

// OpenHistoricalRecovery never generates a new identity or redeems a ticket.
// The installed identity and all ordinary configuration remain unchanged.
func OpenHistoricalRecovery(c Config) (*Client, error) { return openClient(c, true, nil, false) }

func openClient(c Config, existingOnly bool, root *os.File, controlled bool) (*Client, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if root == nil {
		var err error
		if existingOnly {
			if _, err := os.Lstat(c.StateDirectory); err != nil {
				return nil, errors.New("existing node state directory required")
			}
		}
		if err := os.MkdirAll(c.StateDirectory, 0700); err != nil {
			return nil, err
		}
		// SEC-90 slice 3: the state directory is pinned once and checked on
		// its descriptor; the lock, the identity and the revocation marker are
		// opened, read and written below it.
		root, err = pinStateRoot(c.StateDirectory)
		if err != nil {
			return nil, err
		}
		defer root.Close()
	}
	if st, err := journalStat(root); err != nil {
		return nil, err
	} else if st.Mode&0o077 != 0 {
		return nil, errUnsafeStateDirectory
	}
	flags := syscall.O_RDWR | syscall.O_NONBLOCK
	// openat2 requires mode zero when opening an existing lock without O_CREAT.
	var mode uint32
	if !controlled {
		flags |= syscall.O_CREAT
		mode = 0600
	}
	lock, err := openJournalAt(root, "lock", flags, mode)
	if err != nil {
		return nil, err
	}
	fd := int(lock.Fd())
	lockInfo, err := lock.Stat()
	if err != nil {
		lock.Close()
		return nil, err
	}
	lockOwner, ok := lockInfo.Sys().(*syscall.Stat_t)
	if !lockInfo.Mode().IsRegular() || lockInfo.Mode().Perm()&0077 != 0 || !ok || lockOwner.Uid != uint32(os.Geteuid()) {
		lock.Close()
		return nil, errors.New("unsafe node lock file")
	}
	if err = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, errors.New("node state already in use")
	}
	rootInfo, err := root.Stat()
	if err != nil {
		lock.Close()
		return nil, err
	}
	client := &Client{cfg: c, lock: lock, stateRootAtOpen: rootInfo}
	success := false
	defer func() {
		if !success {
			client.Close()
		}
	}()
	// CA files are trusted operator inputs. Bound reads; never fetch trust roots.
	if client.rootPEM, err = readPublic(c.ServerCAFile); err != nil {
		return nil, err
	}
	if client.nodeCA, err = readPublic(c.NodeCAFile); err != nil {
		return nil, err
	}
	if client.trust, err = nodepki.ParseNodeTrust(client.nodeCA); err != nil {
		return nil, errors.New("invalid node CA trust set")
	}
	serverHash := sha256.Sum256(client.rootPEM)
	nodeHash := sha256.Sum256(client.nodeCA)
	data, err := readStateSecretAt(root, "identity.json")
	if controlled {
		defer clear(data)
		if err != nil {
			return nil, errors.New("installed identity required for upgrade")
		}
	}
	if errors.Is(err, os.ErrNotExist) {
		if existingOnly {
			return nil, errors.New("installed identity required for historical recovery")
		}
		// A marker without an identity (identity.json removed but the state
		// directory kept) refuses before a new key is generated or saved.
		if err = client.checkRevocationMarkerAt(root); err != nil {
			return nil, err
		}
		key, csr, e := nodepki.GenerateKeyCSR()
		if e != nil {
			return nil, e
		}
		client.state = state{KeyPEM: key, CSRPEM: csr, ServerURL: c.ServerURL, ServerCAHash: hex.EncodeToString(serverHash[:]), NodeCAHash: hex.EncodeToString(nodeHash[:])}
		if err = client.saveAt(root); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	} else {
		d := json.NewDecoder(bytes.NewReader(data))
		d.DisallowUnknownFields()
		if err = d.Decode(&client.state); err != nil {
			return nil, errors.New("invalid node state")
		}
		if d.Decode(&struct{}{}) != io.EOF {
			return nil, errors.New("trailing node state")
		}
		if client.state.ServerURL != c.ServerURL || client.state.ServerCAHash != hex.EncodeToString(serverHash[:]) || client.state.Sequence < 0 {
			return nil, errors.New("node state trust mismatch")
		}
		// OPS-05 K3: a changed node CA file is accepted only through the
		// rebind record of shapebox node trust-stage (node_trust.go).
		if client.state.NodeCAHash != hex.EncodeToString(nodeHash[:]) && (controlled || client.rebindNodeTrust(root, nodeHash) != nil) {
			return nil, errors.New("node state trust mismatch")
		}
	}
	if c.ExpectedNodeID != "" && client.state.NodeID != "" && c.ExpectedNodeID != client.state.NodeID {
		return nil, errors.New("installed node differs from expected identity")
	}
	// A revoked host stops before any network or enrollment work. Historical
	// recovery commands are explicit operator tools and are not gated; the
	// control plane refuses a revoked node's credentials for them anyway.
	if !existingOnly {
		if err = client.checkRevocationMarkerAt(root); err != nil {
			return nil, err
		}
	}
	csr, err := nodepki.ParseCSR(client.state.CSRPEM)
	if err != nil {
		return nil, errors.New("invalid persisted CSR")
	}
	keyBlock, rest := pem.Decode(client.state.KeyPEM)
	if keyBlock == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("invalid persisted key")
	}
	key, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, errors.New("invalid persisted key")
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("invalid persisted signer")
	}
	publicKey, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !bytes.Equal(publicKey, csr.RawSubjectPublicKeyInfo) {
		return nil, errors.New("persisted CSR key mismatch")
	}
	if err = client.validateQualification(); err != nil {
		return nil, err
	}
	if err = client.validatePending(); err != nil {
		return nil, err
	}
	if existingOnly || controlled {
		if len(client.state.NodeID) != 32 || len(client.state.CertificatePEM) == 0 {
			if controlled {
				return nil, errors.New("installed certificate required for upgrade")
			}
			return nil, errors.New("installed certificate required for historical recovery")
		}
		if err = client.validateIssued(client.installedIdentity(client.state.NodeID), client.state.KeyPEM); err != nil {
			return nil, err
		}
	}
	client.publishNodeIDLocked()
	success = true
	return client, nil
}

// publishNodeIDLocked copies state.NodeID into nodeIdentity. Call it with mu
// held (or before the client is shared) after committing a new state.NodeID.
func (c *Client) publishNodeIDLocked() {
	id := c.state.NodeID
	c.nodeIdentity.Store(&id)
}

// Close waits for in-flight lifecycle, identity, heartbeat and qualification
// work, so the state-directory lock is never released under a running
// operation.
func (c *Client) Close() {
	c.damageRecoveryMu.Lock()
	defer c.damageRecoveryMu.Unlock()
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
	c.identityMu.Lock()
	defer c.identityMu.Unlock()
	c.heartbeatMu.Lock()
	defer c.heartbeatMu.Unlock()
	c.qualificationMu.Lock()
	defer c.qualificationMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lock != nil {
		syscall.Flock(int(c.lock.Fd()), syscall.LOCK_UN)
		c.lock.Close()
		c.lock = nil
	}
}
func readPublic(path string) ([]byte, error) {
	if strings.HasPrefix(path, "/run/credentials/") {
		return readCredential(path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 16385))
	if err != nil || len(b) > 16384 {
		return nil, errors.New("CA exceeds limit")
	}
	return b, nil
}
func (c *Client) save() error {
	root, err := pinStateRoot(c.cfg.StateDirectory)
	if err != nil {
		return err
	}
	defer root.Close()
	return c.saveAt(root)
}

// saveAt replaces identity.json below the pinned state directory (SEC-90
// slice 3): the same temporary file, fsync, rename and directory fsync as
// before, each relative to the descriptor.
func (c *Client) saveAt(root *os.File) error {
	if c.unconfirmed != nil {
		return errIdentityUnconfirmed
	}
	return writeIdentityAt(root, c.state)
}

func writeIdentityAt(root *os.File, next state) error {
	data, err := json.Marshal(next)
	if err != nil {
		return err
	}
	return replaceStateRecordAt(root, ".identity-*", "identity.json", data, nil)
}

// errStateChanged means work done without mu found the state it started from
// changed before it could commit; the result was discarded. It is retryable.
var errStateChanged = errors.New("node state changed during unlocked work; result discarded")

// nodeID reads the installed node identity under a short mu hold. Callers must
// not hold mu.
func (c *Client) nodeID() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state.NodeID
}

// setLifecycleHook installs a hook read by lifecycle code under lifecycleMu.
func (c *Client) setLifecycleHook(set func()) {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	set()
}

// httpClient reads the installed identity; the caller holds mu. post takes the
// snapshot itself and must be called without mu.
func (c *Client) httpClient(withIdentity bool) (*http.Client, *http.Transport, error) {
	if withIdentity && c.revoked {
		return nil, nil, ErrNodeRevoked
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(c.rootPEM) {
		return nil, nil, errors.New("invalid server CA")
	}
	tlsConfig := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}
	if withIdentity {
		pair, err := tls.X509KeyPair(c.state.CertificatePEM, c.state.KeyPEM)
		if err != nil {
			return nil, nil, errors.New("invalid node identity")
		}
		tlsConfig.Certificates = []tls.Certificate{pair}
	}
	transport := &http.Transport{TLSClientConfig: tlsConfig, MaxConnsPerHost: 1, MaxIdleConnsPerHost: 1, ResponseHeaderTimeout: 10 * time.Second, TLSHandshakeTimeout: 10 * time.Second}
	return &http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect rejected") }}, transport, nil
}
func (c *Client) post(ctx context.Context, path string, input, output any, identity bool) error {
	return c.postBounded(ctx, path, input, output, identity, 16384, 65536)
}
func (c *Client) postBounded(ctx context.Context, path string, input, output any, identity bool, requestLimit, responseLimit int) error {
	data, err := json.Marshal(input)
	if err != nil {
		return errors.New("invalid request size")
	}
	if len(data) > requestLimit {
		return &RequestTooLargeError{Path: path, Size: len(data), Limit: requestLimit}
	}
	// Snapshot the identity under mu, then release it for the network call.
	// A caller still holding mu deadlocks here, by design.
	c.mu.Lock()
	client, tr, err := c.httpClient(identity)
	node, certPEM := c.state.NodeID, c.state.CertificatePEM
	c.mu.Unlock()
	if err != nil {
		return err
	}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.ServerURL+path, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	telemetry.SetHeader(ctx, req.Header)
	response, err := client.Do(req)
	if err != nil {
		return &RequestError{Retryable: true}
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, int64(responseLimit)+1))
	if err != nil {
		return &RequestError{Retryable: true}
	}
	if len(body) > responseLimit {
		// Only a 200 reply is typed: an oversize refusal keeps its fatal,
		// untyped error, so a 401 or 403 is never deferred by its size.
		if response.StatusCode == 200 {
			return errOversizedControlPlaneResponse
		}
		return errors.New("response exceeds bound")
	}
	if response.StatusCode != 200 {
		if verifiedRevocation(response, body, identity, node) {
			return c.recordRevocation(node, certPEM, path)
		}
		return &RequestError{Status: response.StatusCode, Retryable: response.StatusCode == 429 || response.StatusCode >= 500, Reason: qualificationRefusalReason(response.StatusCode, body)}
	}
	if err = json.Unmarshal(body, output); err != nil {
		return errInvalidControlPlaneResponse
	}
	return nil
}

// RequestTooLargeError is a request body the client refused to send because
// it is over the route's control-plane ingress bound (CKP-19). Nothing was
// sent, so the control plane applied nothing. It is not retryable: the same
// input encodes to the same size.
type RequestTooLargeError struct {
	Path        string
	Size, Limit int
}

func (e *RequestTooLargeError) Error() string {
	return fmt.Sprintf("control-plane %s request of %d bytes is over its %d-byte bound; not sent", e.Path, e.Size, e.Limit)
}

// errInvalidControlPlaneResponse is a 200 reply that does not decode into the
// expected response.
var errInvalidControlPlaneResponse = errors.New("invalid control-plane response")

// errOversizedControlPlaneResponse is a 200 reply over the response bound. Its
// message is the bound's message for every other status. It is fatal unless
// the caller types it: oversizedRetry for a request whose repetition is safe,
// or the qualification stages' malformed classes.
var errOversizedControlPlaneResponse = errors.New("response exceeds bound")

// oversizedReply is a 200 reply over the response bound to a request whose
// repetition is safe: the control plane may have applied it, but its reply was
// never read, exactly as after a lost reply (a transport error), which is
// already retryable for every request. Retryable reports it, so `run` repeats
// the request with bounded backoff instead of exiting into a crash loop, and a
// one-shot command exits 1 with this typed reason. Only a 200 reply is typed:
// an oversize refusal (any other status, including 401 and 403) keeps the
// untyped, fatal bound error, and its body is never read, so it can never be
// taken for a verified revocation. The request name is a constant.
type oversizedReply struct{ request string }

func (e *oversizedReply) Error() string {
	return "control-plane " + e.request + " reply over the response bound; not read, the same request is safe to repeat"
}

// OversizedReply returns the typed oversize reply that err is or wraps, or
// nil.
func OversizedReply(err error) error {
	var o *oversizedReply
	if errors.As(err, &o) {
		return o
	}
	return nil
}

// oversizedRetry types an oversize 200 reply to request as oversizedReply;
// every other error is returned unchanged.
func oversizedRetry(request string, err error) error {
	if errors.Is(err, errOversizedControlPlaneResponse) {
		return &oversizedReply{request: request}
	}
	return err
}

func (c *Client) Enroll(ctx context.Context) error {
	c.identityMu.Lock()
	defer c.identityMu.Unlock()
	return c.enroll(ctx)
}

// enroll redeems the ticket without holding mu. The caller holds identityMu.
// The issued identity is installed only if the node is still unenrolled with
// the CSR that was redeemed.
func (c *Client) enroll(ctx context.Context) error {
	c.mu.Lock()
	if c.lock == nil {
		c.mu.Unlock()
		return errors.New("client closed")
	}
	if len(c.state.CertificatePEM) > 0 || c.state.NodeID != "" {
		c.mu.Unlock()
		return errors.New("node identity already assigned; explicit recovery required")
	}
	csrPEM, keyPEM := c.state.CSRPEM, c.state.KeyPEM
	c.mu.Unlock()
	ticket, err := readNodeSecret(c.cfg.TicketFile)
	if err != nil {
		return err
	}
	// Release the mutable credential buffer before waiting for the network.
	// The request still owns a separate string for JSON encoding.
	token := strings.TrimSpace(string(ticket))
	clear(ticket)
	var result struct {
		NodeID         string    `json:"node_id"`
		Pool           string    `json:"pool"`
		CertificatePEM string    `json:"certificate_pem"`
		CAPEM          string    `json:"ca_pem"`
		ExpiresAt      time.Time `json:"expires_at"`
	}
	// The persisted CSR makes the redemption idempotent: the control plane
	// returns the same identity for it while the node is unqualified.
	if err = c.post(ctx, "/v1/node-enrollments/redeem", map[string]string{"token": token, "csr_pem": string(csrPEM)}, &result, false); err != nil {
		return oversizedRetry("enrollment", err)
	}
	member, ok := c.trust.ActiveFor([]byte(result.CAPEM))
	if !ok {
		return errors.New("node issuer pin mismatch")
	}
	certBlock, rest := pem.Decode([]byte(result.CertificatePEM))
	if certBlock == nil || certBlock.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return errors.New("invalid issued certificate")
	}
	leaf, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return err
	}
	if verifyUnder(member, leaf) != nil {
		return errors.New("issued certificate is not trusted")
	}
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != "spiffe://shapebox/nodes/"+result.NodeID || len(result.NodeID) != 32 || leaf.IsCA {
		return errors.New("issued node identity mismatch")
	}
	if _, err = tls.X509KeyPair([]byte(result.CertificatePEM), keyPEM); err != nil {
		return errors.New("issued key mismatch")
	}
	if c.cfg.ExpectedNodeID != "" && result.NodeID != c.cfg.ExpectedNodeID {
		return errors.New("issued node differs from expected identity")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lock == nil || len(c.state.CertificatePEM) > 0 || c.state.NodeID != "" || !bytes.Equal(c.state.CSRPEM, csrPEM) || !bytes.Equal(c.state.KeyPEM, keyPEM) {
		return errStateChanged
	}
	// Keep the relay and other callers on the original identity until both
	// syncs succeed. A failed directory sync may already have exposed the
	// rename on disk. A reopen validates that record, while an in-process
	// retry still needs the original ticket and CSR.
	previous := c.state
	c.state.NodeID = result.NodeID
	c.state.CertificatePEM = []byte(result.CertificatePEM)
	if err := c.save(); err != nil {
		c.state = previous
		return err
	}
	c.publishNodeIDLocked()
	return nil
}

// Heartbeat holds heartbeatMu for the whole call, so sequence numbers reach the
// control plane in order, and mu only to advance and persist the sequence. The
// helper probe, generation validation, control-plane call and qualification
// all run without mu.
func (c *Client) Heartbeat(ctx context.Context) error {
	return c.heartbeat(ctx, nil)
}

func (c *Client) heartbeat(ctx context.Context, upgrade *upgradeHeartbeat) error {
	return c.sendHeartbeat(ctx, upgrade, nil)
}

func (c *Client) sendHeartbeat(ctx context.Context, upgrade *upgradeHeartbeat, settlement *upgradeSettlementRead) error {
	c.heartbeatMu.Lock()
	defer c.heartbeatMu.Unlock()
	start := time.Now()
	previous := c.lastHeartbeat
	hold := c.rollbackHold
	if settlement != nil && (ctx == nil || upgrade != nil || hold != nil) {
		return errUpgradeHeartbeat
	}
	if hold != nil {
		if hold.attempted {
			return errUpgradeHeartbeat
		}
		hold.attempted = true
		if upgrade != nil || !hold.valid(ctx, c) {
			return errUpgradeHeartbeat
		}
		if hold.connect != nil {
			release, closePeer, err := hold.connect(ctx)
			if closePeer != nil {
				defer closePeer()
			}
			if err != nil || closePeer == nil || release == nil || !hold.valid(ctx, c) {
				return errUpgradeHeartbeat
			}
			hold.release = release
		}
	}
	// A failed or unacknowledged attempt breaks the timing pair.
	c.lastHeartbeat = heartbeatTiming{}
	c.mu.Lock()
	if c.revoked {
		c.mu.Unlock()
		return ErrNodeRevoked
	}
	if c.lock == nil {
		c.mu.Unlock()
		return errors.New("client closed")
	}
	if len(c.state.CertificatePEM) == 0 {
		c.mu.Unlock()
		return errors.New("node is not enrolled")
	}
	if c.unconfirmed != nil {
		c.mu.Unlock()
		return errIdentityUnconfirmed
	}
	if c.state.Sequence == math.MaxInt64 {
		c.mu.Unlock()
		return errors.New("heartbeat sequence exhausted")
	}
	if hold != nil && !hold.matchesLocked(c) || settlement != nil && c.serviceUpgradePending {
		c.mu.Unlock()
		return errUpgradeHeartbeat
	}
	var identity upgradeHeartbeatIdentity
	if upgrade != nil {
		attempt := *upgrade
		upgrade = &attempt
		if ctx == nil || ctx.Err() != nil || upgrade.preflight == nil || upgrade.publish == nil || !upgrade.expected.Valid() ||
			upgrade.expected.Node != c.state.NodeID || upgrade.expected.Sequence != c.state.Sequence+1 ||
			!c.cfg.AutoQualification || c.cfg.HelperSocket == "" || c.generationProbe == nil || c.qualificationSmoke == nil {
			c.mu.Unlock()
			return errUpgradeHeartbeat
		}
	}
	if upgrade != nil || settlement != nil {
		identity = c.upgradeHeartbeatIdentityLocked()
	}
	c.state.Sequence++
	if err := c.save(); err != nil {
		c.mu.Unlock()
		return err
	}
	sequence, node := c.state.Sequence, c.state.NodeID
	// OPS-05 K3: the trust set loaded at open, and the member that issued
	// the certificate this heartbeat authenticates with.
	trustReport := c.nodeCATrustReport(c.state.CertificatePEM)
	probe, generationProbe, smoke := c.helperProbe, c.generationProbe, c.qualificationSmoke
	suspendRecovery := c.suspendRecoveryAdvertised()
	suspendAbort := c.suspendAbortAdvertised()
	suspendDisposal := c.suspendResidueDisposalAdvertised()
	damageFence := c.checkpointDamageFenceAdvertised()
	c.mu.Unlock()
	caps := map[string]any{"os": runtime.GOOS, "arch": runtime.GOARCH, "logical_cpus": runtime.NumCPU(), "reported_only": true}
	if info, err := os.Stat("/dev/kvm"); err == nil {
		caps["kvm_device_present"] = info.Mode()&os.ModeCharDevice != 0
	} else {
		caps["kvm_device_present"] = false
	}
	if c.cfg.HelperSocket != "" {
		caps["helper_observation"] = observeHelper(ctx, c.cfg.HelperSocket, probe)
	}
	// CKP-105 follow-up S2: the CP issues a suspend recovery probe only to a
	// node that advertises it.
	if suspendRecovery {
		caps[machines.SuspendRecoveryCapability] = 1
	}
	// CKP-105 follow-up S4: the CP admits and hands out a suspend abort
	// only for a node that advertises it.
	if suspendAbort {
		caps[machines.SuspendAbortCapability] = 1
	}
	// CKP-105 follow-up S5b: the CP admits an R4 residue disposal only for a
	// node that advertises its delivery.
	if suspendDisposal {
		caps[machines.SuspendResidueDisposalCapability] = 1
	}
	// CKP-10 S2: the CP admits a damage fence only for a node that
	// advertises its delivery.
	if damageFence {
		caps[machines.CheckpointDamageFenceCapability] = 1
	}
	// REL-05 A2: report the compiled epoch and the node floor, raising the floor
	// first when that is due. A failed raise is retried at the next heartbeat; the
	// report then still carries the floor as it is on disk.
	floor, _ := observeSecurityFloor(c.cfg.StateDirectory, c.securityEpoch())
	caps[SecurityFloorCapability] = floor.capability()
	caps[nodepki.NodeCATrustCapability] = trustReport
	var generation string
	var generationErr error
	var observed *hostruntime.GenerationObservation
	if c.cfg.AutoQualification {
		if generationProbe == nil || smoke == nil || caps["helper_observation"].(helperObservation).PreflightStatus != "PreflightPassed" {
			generationErr = errors.New("qualification helper unavailable")
		} else {
			g, e := generationProbe(ctx, c.cfg.HelperSocket)
			if e != nil || !g.Valid() || !g.RestrictedNetwork || g.Generation.PreflightPolicySHA256 == "" {
				generationErr = errors.New("complete qualification profile unavailable")
			} else {
				generation = g.SHA256
				caps["host_generation_sha256"] = generation
				copyRuntimeProfiles(caps, g)
				observed = &g
			}
		}
		// CKP-22: every heartbeat re-evaluates the host stack against the
		// sanctioned baseline. A failed generation probe is an unverified
		// stack, never a sanctioned one.
		caps["host_stack"] = c.evaluateHostStack(observed)
	}
	var result heartbeatResponse
	var raw json.RawMessage
	var reply any = &result
	if upgrade != nil {
		if generationErr != nil || generation != upgrade.expected.Generation || !upgrade.preflight(ctx) {
			return errUpgradeHeartbeat
		}
		if err := c.checkUpgradeHeartbeat(ctx, identity, upgrade); err != nil {
			return err
		}
		caps["service_upgrade"] = upgrade.expected.Pending
		reply = &raw
	} else {
		if hold == nil {
			c.addTerminalReport(ctx, node, sequence, caps)
			if settlement != nil && generation != "" && settlement.capture(caps) &&
				c.checkHeartbeatIdentity(ctx, identity, node, sequence) == nil {
				reply = &raw
			}
		}
		c.addRestartObservation(ctx, node, sequence, generation, caps)
		if hold != nil {
			if generationErr != nil || generation != hold.registration.Generation || caps["service_invocation_id"] != hold.invocation || hold.intact(ctx, c) != nil {
				return errUpgradeHeartbeat
			}
			reply = &raw
		}
	}
	// The sequence was persisted before posting. Ordinary heartbeats may
	// advance after a lost reply. An upgrade requires this exact sequence.
	post := time.Now()
	if err := c.post(ctx, "/v1/nodes/heartbeat", c.heartbeatEnvelope(sequence, caps), reply, true); err != nil {
		if (upgrade != nil || hold != nil) && !errors.Is(err, ErrNodeRevoked) {
			return errUpgradeHeartbeat
		}
		return oversizedRetry("heartbeat", err)
	}
	if settlement != nil && raw != nil && json.Unmarshal(raw, &result) != nil {
		return errInvalidControlPlaneResponse
	}
	if upgrade != nil && !upgrade.decode(raw, &result) || hold != nil && !hold.decode(raw, &result) {
		return errUpgradeHeartbeat
	}
	if result.ID != node || result.Sequence != sequence || (result.State != "Validating" && result.State != "Ready") {
		return errors.New("unexpected heartbeat acknowledgement")
	}
	ack := time.Now()
	defer func() {
		previous.logSpacing(start, post)
		c.lastHeartbeat = heartbeatTiming{post: post, ack: ack, end: time.Now()}
	}()
	if upgrade != nil {
		// Record only acceptance of the heartbeat. Qualification can
		// independently defer, fail or require recovery after this point.
		checkIdentity := func() error {
			return c.checkUpgradeHeartbeat(ctx, identity, upgrade)
		}
		if err := upgrade.publishChecked(ctx, checkIdentity); err != nil {
			return err
		}
	}
	// Only the installer can release a held source restart after
	// independent confirmation. A failure is terminal for this client,
	// even when the ordinary heartbeat itself was committed.
	if hold != nil {
		intact := func() error { return hold.intact(ctx, c) }
		if err := intact(); err != nil {
			return err
		}
		err := hold.release(ctx, intact)
		// AwaitRelease checks the selector immediately before confirming.
		// The installer may retire it as soon as it receives that reply.
		if check := hold.restartIntact(ctx, c); check != nil {
			return check
		}
		if err != nil {
			return errUpgradeHeartbeat
		}
		c.rollbackHold = nil
	}
	var qualificationErr error
	if c.cfg.AutoQualification {
		if generationErr != nil {
			return qualificationHeartbeatError(&RequestError{Retryable: true})
		}
		qualificationErr = qualificationHeartbeatError(c.qualify(ctx, generation, result.LinuxSmokeCurrent))
	}
	if settlement != nil && raw != nil && (qualificationErr == nil || HeartbeatAccepted(qualificationErr)) {
		settlement.confirm(ctx, c, identity, node, sequence, generation, raw)
	}
	return qualificationErr
}

// EnsureEnrolled creates an identity only when none has been installed. Existing
// identities must still match their pinned issuer/key and validity; failures do
// not discard state or redeem a new ticket. Revocation is enforced by heartbeat.
func (c *Client) EnsureEnrolled(ctx context.Context) error {
	c.identityMu.Lock()
	defer c.identityMu.Unlock()
	c.mu.Lock()
	if c.lock == nil {
		c.mu.Unlock()
		return errors.New("client closed")
	}
	if len(c.state.CertificatePEM) == 0 {
		c.mu.Unlock()
		return c.enroll(ctx)
	}
	defer c.mu.Unlock()
	if c.cfg.ExpectedNodeID != "" && c.state.NodeID != c.cfg.ExpectedNodeID {
		return errors.New("installed node differs from expected identity")
	}
	if len(c.state.NodeID) != 32 {
		return errors.New("invalid installed node identity")
	}
	return c.validateIssued(c.installedIdentity(c.state.NodeID), c.state.KeyPEM)
}

// Scheduling hints are replaced, never merged with previous observations.
func copyRuntimeProfiles(caps map[string]any, g hostruntime.GenerationObservation) {
	delete(caps, "runtime_profiles")
	delete(caps, "runtime_profiles_generation_sha256")
	if g.Valid() && len(g.RuntimeProfiles) > 0 {
		caps["runtime_profiles"] = append([]string{}, g.RuntimeProfiles...)
		caps["runtime_profiles_generation_sha256"] = g.SHA256
	}
}

// Optional node diagnostics never displace a required capability or an
// upgrade report. Measure the complete request with the same encoder as post.
func (c *Client) heartbeatEnvelope(sequence int64, caps map[string]any) map[string]any {
	envelope := map[string]any{"sequence": sequence, "capabilities": caps}
	if c.publicationWorkers.Load() > 0 {
		const key = "publication_storage_full_total"
		caps[key] = c.publicationStorageFull.Load()
		if data, err := json.Marshal(envelope); err != nil || len(data) > 16384 {
			delete(caps, key)
		}
	}
	return envelope
}
