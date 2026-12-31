//go:build linux && integration && ins01vm

package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/release"
	"golang.org/x/sys/unix"
)

const ins01PairDir = "/root/ins01vm/pair"

// INS01RollbackPair selects the fixed ci.5 to ci.6 health-failure drill.
// The ordinary source and all writer-only fixtures retain their own policy.
const INS01RollbackPair = ins01RollbackReview != ""

const ins01SourceWritesState = !INS01RollbackPair

type ins01ReleasePins struct {
	Agent     string `json:"agent_sha256"`
	Archive   string `json:"archive_sha256"`
	Compat    string `json:"compat_sha256"`
	Manifest  string `json:"manifest_sha256"`
	Signature string `json:"signature_sha256"`
	Source    string `json:"source_commit"`
}

type ins01PairReview struct {
	CPRelease        string           `json:"cp_release"`
	CPSchemaVersion  int              `json:"cp_schema_version"`
	MinSecurityEpoch int              `json:"min_security_epoch"`
	PreviousRelease  string           `json:"previous_release"`
	Publisher        string           `json:"publisher"`
	R1               ins01ReleasePins `json:"r1"`
	R2               ins01ReleasePins `json:"r2"`
}

type ins01PairInput struct {
	stamp upgradeJournalStamp
	body  string
}

// Pin the complete canonical review, including the publisher, signatures,
// archives and both manifests. No runtime input can opt into this pair.
func (r ins01PairReview) rollbackReviewMatches() bool {
	if !INS01RollbackPair {
		return false
	}
	raw, err := json.Marshal(r)
	return err == nil && hash(append(raw, '\n')) == ins01RollbackReview
}

func ins01PairBase(version string) string { return "shapebox-" + version + "-linux-amd64" }

// Capture identities on each side of the path-based release verifier. Only
// read small plan and form bytes here. The VM must exclude other writers.
func readINS01PairInputs(p Plan, planPath string) (map[string]ins01PairInput, error) {
	if rootPath(ins01PairDir, true) != nil {
		return nil, ErrRecoveryRequired
	}
	dir, err := os.Open(ins01PairDir)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	defer dir.Close()
	parent, ok := ownerDirectoryStamp(dir)
	names, err := journalNames(dir, 8)
	if !ok || err != nil || len(names) != 8 {
		return nil, ErrRecoveryRequired
	}
	inputs := map[string]ins01PairInput{ins01PairDir: {stamp: parent}}
	files := []string{"publisher.pem"}
	for _, version := range []string{ins01R1, ins01R2} {
		base := ins01PairBase(version)
		files = append(files, base+".manifest.json", base+".manifest.sig", base+".tar.gz")
	}
	for _, name := range files {
		var st unix.Stat_t
		if unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil ||
			st.Mode != unix.S_IFREG|0600 || st.Uid != 0 || st.Gid != 0 || st.Nlink != 1 ||
			uint64(st.Dev) != parent.Dev || st.Size <= 0 || st.Size > release.MaxArchiveBytes {
			return nil, ErrRecoveryRequired
		}
		inputs[ins01PairDir+"/"+name] = ins01PairInput{stamp: interruptedStamp(st)}
	}
	read := func(path string, mode uint32) bool {
		if _, exists := inputs[path]; exists || !safePathText(path) || rootPath(path, false) != nil {
			return false
		}
		parent, err := os.Open(filepath.Dir(path))
		if err != nil {
			return false
		}
		defer parent.Close()
		file, stamp, err := readUpgradeForm(int(parent.Fd()), filepath.Base(path), mode)
		if err != nil || !rollbackRootMatches(parent, filepath.Dir(path)) {
			return false
		}
		inputs[path] = ins01PairInput{stamp, file.body}
		return true
	}
	if !read(ins01PairDir+"/review.json", 0600) ||
		INS01RollbackPair && hash([]byte(inputs[ins01PairDir+"/review.json"].body)) != ins01RollbackReview ||
		!read(planPath, 0600) ||
		!read(p.HelperPreflight.Path, 0600) || !read(configRoot+"/preflight.json", 0600) {
		return nil, ErrRecoveryRequired
	}
	for _, unit := range installationUnits(p) {
		if !read(unitPath(unit), 0644) {
			return nil, ErrRecoveryRequired
		}
	}
	final, ok := ownerDirectoryStamp(dir)
	if !ok || final != parent {
		return nil, ErrRecoveryRequired
	}
	return inputs, nil
}

// INS01VMEnrollment holds public observations from the disposable control
// plane. It must come from the active enrollment, never from node state.
type INS01VMEnrollment struct {
	Node, Generation string
	Fingerprint      [32]byte
	LeafDER          []byte
	CycleApproval    string // Separate operator input only for the ins01cycle test.
}

type ins01VerifiedRelease struct {
	manifest release.Manifest
	compat   *release.CompatRecord
	agent    release.Entry
}

// Match both signed roles against this build. A missing initialization
// permission on the candidate never changes the source's actual floor.
func ins01ExpectedRelease(version, floor string, writes bool) bool {
	switch version {
	case ins01R1:
		return floor == ins01SourceFloor && writes == ins01SourceWritesState
	case ins01R2:
		return floor == ins01R1 && writes == !INS01EligiblePair
	}
	return false
}

func ins01ExpectedDisposition() upgradeDisposition {
	if INS01EligiblePair {
		return upgradeInspectBackups
	}
	return upgradeRetainStateRisk
}

func (review ins01PairReview) verify(ctx context.Context, pub ed25519.PublicKey, version string, want ins01ReleasePins) (ins01VerifiedRelease, bool) {
	if len(want.Source) != 40 || !validHash(want.Archive) {
		return ins01VerifiedRelease{}, false
	}
	base := ins01PairDir + "/" + ins01PairBase(version)
	m, compat, digests, err := release.VerifyWithDigests(ctx, base+".manifest.json", base+".manifest.sig", base+".tar.gz", pub, release.Expectation{
		Version: version, OS: "linux", Arch: "amd64", MinSecurityEpoch: review.MinSecurityEpoch,
		ExpectedSourceCommit: want.Source, ExpectedArchiveSHA256: want.Archive,
	})
	agent, ok := release.UpgradeNodeAgent(m, compat, review.CPSchemaVersion)
	if err != nil || !ok || compat == nil || compat.Record.Version != 2 || compat.Epoch() != review.MinSecurityEpoch ||
		compat.Record.CPMinSchemaVersion != review.CPSchemaVersion ||
		!ins01ExpectedRelease(version, compat.Record.NodeRollbackFloor, compat.Record.HelperStartWritesState) {
		return ins01VerifiedRelease{}, false
	}
	got := ins01ReleasePins{
		Agent: agent.SHA256, Archive: m.Archive.SHA256, Compat: compat.SHA256,
		Manifest: digests.ManifestSHA256, Signature: digests.SignatureSHA256, Source: m.SourceCommit,
	}
	return ins01VerifiedRelease{m, compat, agent}, got == want
}

// CheckINS01VMSignedPair compares test releases against a running installation.
// Extraction is exclusive to a fresh directory on the disposable VM. No files
// under the installation are written. No authority or writer lease is acquired.
func CheckINS01VMSignedPair(ctx context.Context, p Plan, planPath, pin string, enrollment INS01VMEnrollment) (string, error) {
	plan, err := PlanFileBytes(p)
	if err != nil || upgradeReviewExpired(ctx) || os.Geteuid() != 0 || p.Snapshot.Architecture != "amd64" || p.Forwarding != nil || p.RuntimeTrust == nil || !validHash(pin) {
		return "preflight", ErrRecoveryRequired
	}
	inputs, err := readINS01PairInputs(p, planPath)
	if err != nil || inputs[planPath].body != string(plan) {
		return "inputs", ErrRecoveryRequired
	}
	raw := inputs[ins01PairDir+"/review.json"].body
	var review ins01PairReview
	if hash([]byte(raw)) != pin {
		return "pair-pin", ErrRecoveryRequired
	}
	if !strings.HasSuffix(raw, "\n") || !canonicalUpgradeRecord(strings.TrimSuffix(raw, "\n"), &review) ||
		review.CPRelease != ins01R2 || review.PreviousRelease != ins01R1 || !release.ValidUpgradeWindow(review.CPRelease, review.PreviousRelease) ||
		review.CPSchemaVersion != 118 || review.MinSecurityEpoch != 0 || review.R1.Agent != p.Agent.SHA256 ||
		review.R1.Agent == review.R2.Agent || review.R1.Source == review.R2.Source {
		return "review", ErrRecoveryRequired
	}
	pub, err := release.ReadTrustedKey(ins01PairDir + "/publisher.pem")
	if err != nil || release.KeyID(pub) != review.Publisher {
		return "publisher", ErrRecoveryRequired
	}
	r1, ok := review.verify(ctx, pub, review.PreviousRelease, review.R1)
	if !ok || r1.agent.Size != installedUpgradeAgentSize(p) {
		return "current", ErrRecoveryRequired
	}
	r2, ok := review.verify(ctx, pub, review.CPRelease, review.R2)
	if !ok {
		return "candidate", ErrRecoveryRequired
	}
	// Change one independently reviewed R2 pin at a time in memory.
	wrongSource, wrongArchive := review.R2, review.R2
	wrongSource.Source, wrongArchive.Archive = review.R1.Source, review.R1.Archive
	for _, wrong := range []ins01ReleasePins{wrongSource, wrongArchive} {
		if _, accepted := review.verify(ctx, pub, review.CPRelease, wrong); accepted || upgradeReviewExpired(ctx) {
			return "mismatch", ErrRecoveryRequired
		}
	}
	current, candidate := r1.agent, r2.agent
	target, ok := upgradedPlan(p, r2.manifest)
	if !ok || target.Digest == p.Digest || target.Agent.SHA256 != candidate.SHA256 || installedUpgradeAgentSize(target) != candidate.Size {
		return "target-plan", ErrRecoveryRequired
	}
	back, ok := upgradedPlan(target, r1.manifest)
	restored, err := PlanFileBytes(back)
	if !ok || err != nil || !bytes.Equal(plan, restored) || ValidatePlan(p) != nil {
		return "reverse-plan", ErrRecoveryRequired
	}
	// Only the self digest and installed executable path should change.
	match := func(path string, before, after []byte) bool {
		return inputs[path].body == string(before) && !bytes.Equal(before, after) &&
			bytes.Equal(bytes.ReplaceAll(before, []byte(current.SHA256), []byte(candidate.SHA256)), after)
	}
	from, to, ok := upgradedPreflights(p, target, upgradeInitialInstall{
		Plan: string(plan), HelperPreflight: inputs[p.HelperPreflight.Path].body,
	})
	if !ok || !match(configRoot+"/preflight.json", from, to) {
		return "preflight-files", ErrRecoveryRequired
	}
	for _, unit := range installationUnits(p) {
		path := unitPath(unit)
		before, oldOK := InstalledFileBytes(p, path)
		after, newOK := InstalledFileBytes(target, path)
		if !oldOK || !newOK || !match(path, before, after) {
			return "unit-files", ErrRecoveryRequired
		}
	}
	base := ins01PairDir + "/" + ins01PairBase(ins01R2)
	archive := upgradeReleaseArchive{Manifest: base + ".manifest.json", Signature: base + ".manifest.sig", Archive: base + ".tar.gz", Key: pub}
	if step := checkINS01VMPreIntent(ctx, p, enrollment, review, archive, r1, r2); step != "" {
		return step, ErrRecoveryRequired
	}
	final, err := readINS01PairInputs(p, planPath)
	if err != nil || !reflect.DeepEqual(inputs, final) || upgradeReviewExpired(ctx) {
		return "final-read", ErrRecoveryRequired
	}
	return "", nil
}

// Exercise the real read-only checks that precede an intent. The only history
// inputs here are the signed releases. In particular there is no invented
// authorization, replay history, owner or prior installation receipt.
func checkINS01VMPreIntent(ctx context.Context, p Plan, enrollment INS01VMEnrollment, review ins01PairReview, a upgradeReleaseArchive, r1, r2 ins01VerifiedRelease) string {
	evidence := upgradePlanEvidence{
		Installed: p, InstalledRelease: r1.manifest.Version, DataFloor: r1.compat.Record.NodeRollbackFloor,
		Manifest: r2.manifest, Compat: r2.compat, SecurityFloor: &review.MinSecurityEpoch,
	}
	if !a.matches(ctx, evidence) {
		return "archive"
	}
	// Exercise the real interruption decision for the selected pair.
	// Keep the signed floor even when the source has a newer version.
	if evidence.DataFloor != ins01SourceFloor || evidence.Compat.Record.NodeRollbackFloor != ins01R1 {
		return "floor"
	}
	disposition, err := rollbackDisposition(upgradeHistoricalProof{upgradePlanEvidence: evidence}, 7)
	if err != nil || disposition != ins01ExpectedDisposition() {
		return "rollback"
	}
	ca, err := readPinned(Pin{configRoot + "/node-ca.pem", p.NodeCA.SHA256}, nodepki.MaxPEMBytes)
	if err != nil {
		return "ca"
	}
	expiry, err := genesisCertificateExpiry(enrollment.Node, enrollment.Fingerprint, ca, enrollment.LeafDER)
	if err != nil {
		return "leaf"
	}
	wrong := enrollment.Fingerprint
	wrong[0] ^= 1
	if _, err := genesisCertificateExpiry(enrollment.Node, wrong, ca, enrollment.LeafDER); err != ErrRecoveryRequired {
		return "leaf-mismatch"
	}
	trust, err := readPinned(Pin{configRoot + "/runtime-trust.json", p.RuntimeTrust.SHA256}, maxJSON)
	var keys runtimeTrustDocument
	if err != nil || validateRuntimeTrust(trust) != nil || decode(trust, &keys) != nil || keys.NodeID != enrollment.Node {
		return "trust"
	}
	opt, err := os.Open("/opt")
	if err != nil {
		return "opt"
	}
	defer opt.Close()
	dest, err := upgradeDestination(ctx, opt, p, r2.agent.SHA256, true)
	if err != nil || !rollbackRootMatches(opt, "/opt") {
		return "destination"
	}
	live, err := observeRunningUpgrade(ctx, p, p.Agent.SHA256)
	if err != nil || dest.installed[1] != live.process.executable || dest.installed[1] != live.nodeProcess.executable {
		return "installed-image"
	}
	step := ""
	after, err := withRunningProcesses(ctx, live.node.MainPID, live.helper.MainPID, func() (runningUpgradeUnits, error) {
		if step = checkINS01VMSource(ctx, a, review, r2); step != "" {
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		observation, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		g, err := runningGenesis(observation, p)
		if err != nil || g.RuntimeTrustSHA256 != p.RuntimeTrust.SHA256 || g.Helper.SHA256 != enrollment.Generation {
			step = "genesis-sample"
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		if checkUpgradeHost(p, g.Host, g.Helper.Generation, expiry, time.Now()) != nil || upgradeReviewExpired(observation) {
			step = "host"
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		return observeRunningUpgrade(observation, p, p.Agent.SHA256)
	})
	if step != "" {
		return step
	}
	if err != nil || live != after {
		return "live-change"
	}
	final, err := upgradeDestination(ctx, opt, p, r2.agent.SHA256, true)
	if err != nil || final != dest || !rollbackRootMatches(opt, "/opt") {
		return "destination-change"
	}
	return ""
}

// Release extraction is exclusive and uses a separate guest-local path. The
// guest is destroyed after the observation. Never install or execute this copy.
func checkINS01VMSource(ctx context.Context, a upgradeReleaseArchive, review ins01PairReview, r2 ins01VerifiedRelease) string {
	const out = "/root/ins01vm/verified-r2"
	want := release.Expectation{
		Version: ins01R2, OS: "linux", Arch: "amd64", MinSecurityEpoch: review.MinSecurityEpoch,
		ExpectedSourceCommit: review.R2.Source, ExpectedArchiveSHA256: review.R2.Archive,
	}
	m, c, err := release.ExtractWithCompat(ctx, a.Manifest, a.Signature, a.Archive, a.Key, want, out)
	if err != nil || !reflect.DeepEqual(m, r2.manifest) || !reflect.DeepEqual(c, r2.compat) {
		return "extraction"
	}
	path := out + "/" + r2.agent.Path
	if rootPath(path, false) != nil {
		return "source-path"
	}
	source, err := os.Open(path)
	if err != nil {
		return "source-open"
	}
	defer source.Close()
	var before, after, named unix.Stat_t
	if unix.Fstat(int(source.Fd()), &before) != nil || before.Mode != unix.S_IFREG|0755 ||
		before.Size != r2.agent.Size || before.Nlink != 1 || before.Uid != 0 || before.Gid != 0 ||
		streamUpgradeAgent(ctx, source, io.Discard, r2.agent.SHA256, r2.agent.Size) != nil ||
		unix.Fstat(int(source.Fd()), &after) != nil || unix.Lstat(path, &named) != nil ||
		interruptedStamp(before) != interruptedStamp(after) || interruptedStamp(before) != interruptedStamp(named) {
		return "source-stream"
	}
	return ""
}
