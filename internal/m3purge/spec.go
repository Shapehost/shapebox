// Package m3purge is the one-run, allowlisted purge of the secret files that
// the M3 teardown (internal/m3teardown, revision r3) archived for the 19
// November installation (H3′ = purge). It is bound to that one installation:
// its teardown state directory, its four "m3-20261119" recovery anchors and
// the inventories the teardown recorded for every archived tree.
//
// Nothing is derived from the live archive alone. The removal set is computed
// from the teardown's own immutable records (the receipt, the manifest it
// names, and the settled and forwarding step records), filtered through a
// static, reviewed table of secret files (Secrets). The live archive must
// then equal those records exactly, inode for inode and byte for byte, before
// plan writes anything and again before apply removes anything. Every other
// archived file (configuration, certificates, binaries, journals, receipts,
// the anchors' owner records), the teardown state (manifest, step journal,
// database dump, receipt) and the 18 November installation's anchors (H3 =
// retain) are kept and verified unchanged.
//
// Removal is unlink(2) of the one name of a single-link file: see
// docs/runbooks/m3-lab02-fresh-cycle.md, "Purge archived secrets (H3′)", for
// what that does and does not remove on lab02's filesystems.
package m3purge

import (
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/shapehost/shapebox/internal/m3teardown"
)

const (
	// Installation is the archive the purge is bound to; Retained is the one
	// whose anchors must never be touched.
	Installation = "m3-20261119"
	Retained     = "m3-20261118"

	Version = 1
	Stage   = m3teardown.LabRoot + "/m3-purge-20261119"
	// StateDir holds the lock, plan, step journal and receipt.
	StateDir = Stage + "/state"

	planName     = "plan.json"
	receiptName  = "receipt.json"
	lockName     = "lock"
	stepsDirName = "steps"

	// The teardown's state (m3teardown.StateDir for Install20261119) and its
	// file names (internal/m3teardown spec.go and apply.go).
	TeardownState          = m3teardown.LabRoot + "/m3-teardown-20261119/state"
	teardownManifest       = "manifest.json"
	teardownReceipt        = "complete.json"
	teardownLock           = "lock"
	teardownDump           = "database.dump"
	teardownSettledStep    = "steps/06-paths-settled.done.json"
	teardownForwardStep    = "steps/03-forwarding-rollback.done.json"
	teardownStepsSettled   = "06-paths-settled"
	teardownStepsForward   = "03-forwarding-rollback"
	teardownScope          = "archive the persistent M3 lab02 installation; dump its database; keep the object store, PostgreSQL, release and candidate inputs"
	teardownAnchorOwner    = "owner.json"
	teardownVersion        = 2
	settledMutation        = "settled_after_stop"
	forwardingMutation     = "forwarding_rolled_back"
	maxTeardownRecord      = 8 << 20
	maxPurgeRecord         = 64 << 20
	maxInventory           = 32768
	maxFileBytes           = 2 << 30
	scope                  = "unlink the allowlisted secret files the m3-20261119 teardown archived; keep every other archived file, the teardown state and the m3-20261118 anchors"
	independentObservation = "required: this receipt is the executor's own record, not an independent observation"
)

// Filesystem types whose unlink semantics the runbook documents (statfs
// f_type). Anything else is refused.
const (
	FSExt4 int64 = 0xEF53
	FSXFS  int64 = 0x58465342
)

// AnchorsOf is the four per-filesystem anchors an installation's teardown
// creates (m3teardown.Use).
func AnchorsOf(name string) []string {
	return []string{
		"/etc/.agents-cloud-recovery-" + name,
		"/opt/.agents-cloud-recovery-" + name,
		"/var/lib/.agents-cloud-recovery-" + name,
		m3teardown.DataRoot + "/.recovery-" + name,
	}
}

func under(p, root string) bool { return p == root || strings.HasPrefix(p, root+"/") }

// bind selects the 19 November installation in m3teardown, whose Allowlist,
// Anchors and StateDir the purge reads.
func bind() error {
	m3teardown.Use(m3teardown.Install20261119)
	if m3teardown.ArchiveID != Installation || m3teardown.StateDir != TeardownState {
		return fmt.Errorf("teardown binding differs: %s %s", m3teardown.ArchiveID, m3teardown.StateDir)
	}
	for i, a := range AnchorsOf(Installation) {
		if m3teardown.Anchors[i] != a {
			return fmt.Errorf("teardown anchors differ: %v", m3teardown.Anchors)
		}
	}
	return nil
}

// Owner is who may own a secret file, as the install tool and the product
// created it.
type Owner string

const (
	OwnerRoot Owner = "root"
	// OwnerCP is the control-plane account the teardown bound from the
	// cp-prepare receipt (manifest control_plane_account, 987 on 19 November).
	OwnerCP Owner = "control_plane_account"
	// OwnerNode is the node account 61002:61002 (the node agent's state).
	OwnerNode Owner = "node_account"
)

// Secret is one reviewed class of archived secret file. Source is the
// allowlisted teardown source tree; Rel is the exact path inside it, or
// Pattern a whole-name pattern for files whose names carry a digest. Required
// files must be in the recorded inventory; optional ones are removed only if
// recorded.
type Secret struct {
	Class    string `json:"class"`
	Source   string `json:"source"`
	Rel      string `json:"rel,omitempty"`
	Pattern  string `json:"pattern,omitempty"`
	Required bool   `json:"required"`
	Owner    Owner  `json:"owner"`
	Why      string `json:"why"`
}

// Secrets is the complete removal allowlist. Anything not matched here stays.
// The tool-created trees are bound path by path by the teardown's shape check
// (internal/m3teardown/shape.go), so their entries are required. The product
// trees are bound by the product installer's completion journal
// (services-configuration) or recorded as settled after the node stopped
// (service-agent).
func Secrets() []Secret {
	cp, ca, input, cfg, node := m3teardown.CPEtc, m3teardown.CADir, m3teardown.InputEtc, m3teardown.ConfigRoot, m3teardown.NodeState
	return []Secret{
		{Class: "database-url", Source: cp, Rel: "private/database-url", Required: true, Owner: OwnerCP, Why: "PostgreSQL URL with the dedicated role's password"},
		{Class: "server-tls-key", Source: cp, Rel: "private/server-key.pem", Required: true, Owner: OwnerCP, Why: "control-plane TLS leaf private key"},
		{Class: "node-issuer-key", Source: cp, Rel: "private/node-ca/ca-key.pem", Required: true, Owner: OwnerCP, Why: "node certificate issuer private key"},
		{Class: "execution-signing-key", Source: cp, Rel: "private/execution.key", Required: true, Owner: OwnerCP, Why: "execution grant signing key"},
		{Class: "bootstrap-token", Source: cp, Rel: "private/bootstrap.token", Required: true, Owner: OwnerCP, Why: "administrator bootstrap token"},
		{Class: "server-ca-key", Source: ca, Rel: "ca-key.pem", Required: true, Owner: OwnerRoot, Why: "server CA private key"},
		{Class: "enrollment-ticket", Source: input, Rel: "ticket", Required: true, Owner: OwnerRoot, Why: "node enrollment ticket copy (install tool)"},
		{Class: "enrollment-ticket", Source: cfg, Rel: "ticket", Required: true, Owner: OwnerRoot, Why: "node enrollment ticket copy (product installer, the one unhashed secret input)"},
		{Class: "publication-credentials", Source: cfg, Rel: "publication-credentials.json", Owner: OwnerRoot, Why: "publication store credentials, when installed"},
		{Class: "node-identity", Source: node, Rel: "identity.json", Required: true, Owner: OwnerNode, Why: "node private key, certificate and any pending rotation key"},
		{Class: "node-identity", Source: node, Pattern: `\.identity-[0-9]+`, Owner: OwnerNode, Why: "an interrupted identity write (temporary copy of identity.json)"},
		{Class: "node-certificate-recovery", Source: node, Rel: "certificate-recovery.json", Owner: OwnerNode, Why: "certificate recovery state with its private key"},
		{Class: "node-certificate-recovery", Source: node, Pattern: `certificate-recovery-[0-9a-f]{64}\.json`, Owner: OwnerNode, Why: "archived certificate recovery with its private key"},
		// internal/nodeclient saveCertificateRecovery: os.CreateTemp(dir, ".certificate-recovery-").
		{Class: "node-certificate-recovery", Source: node, Pattern: `\.certificate-recovery-[0-9]+`, Owner: OwnerNode, Why: "an interrupted certificate recovery write (temporary copy with its private key)"},
	}
}

// match reports whether rel (inside s.Source) is this secret.
func (s Secret) match(rel string) bool {
	if s.Rel != "" {
		return rel == s.Rel
	}
	return !strings.Contains(rel, "/") && regexp.MustCompile(`^(?:`+s.Pattern+`)$`).MatchString(rel)
}

// secretLike are names an archive file could carry if it held key material
// that Secrets does not name. Plan lists such files for review (they are
// kept); none exist in the 19 November archive shape.
var secretLike = regexp.MustCompile(`(?i)(key|token|ticket|secret|password|credential|identity|\.pem$|database-url)`)

// PrintAllowlist writes the static scope without touching the host.
func PrintAllowlist(w io.Writer) {
	fmt.Fprintf(w, "installation: %s (anchors %s)\n", Installation, strings.Join(AnchorsOf(Installation), " "))
	fmt.Fprintf(w, "scope: %s\n", scope)
	fmt.Fprintf(w, "input: teardown state %s (receipt %s, manifest %s by its reviewed sha256, %s, %s)\n", TeardownState, teardownReceipt, teardownManifest, teardownSettledStep, teardownForwardStep)
	for _, s := range Secrets() {
		name := s.Rel
		if name == "" {
			name = "/^" + s.Pattern + "$/"
		}
		req := "optional"
		if s.Required {
			req = "required"
		}
		fmt.Fprintf(w, "remove: %s: %s/%s in its archive target [%s, owner %s]: %s\n", s.Class, s.Source, name, req, s.Owner, s.Why)
	}
	fmt.Fprintf(w, "keep: every other archived file and directory, the anchors' %s, the teardown state (manifest, steps, database dump, receipt)\n", teardownAnchorOwner)
	fmt.Fprintf(w, "never touched: the %s anchors %s (H3 = retain), verified unchanged\n", Retained, strings.Join(AnchorsOf(Retained), " "))
	fmt.Fprintf(w, "removal: unlinkat(2) of a single-link regular file whose device, inode, owner, mode, size and sha256 equal the teardown's record, through directory descriptors opened without following links, on ext4 or XFS only, with no mount under an anchor and no process holding it open; no overwrite (see the runbook)\n")
	fmt.Fprintf(w, "state: %s\n", StateDir)
}
