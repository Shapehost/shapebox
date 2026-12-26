// Command android-qualification-review verifies the private, normalized input
// from android_qualification_review.py. It never contacts a node or database.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/fsidentity"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/resourcepolicy"
)

type expectedResources struct {
	Policy               resourcepolicy.Policy            `json:"policy"`
	Fleet                hostruntime.FleetLimits          `json:"fleet"`
	QualificationReserve hostruntime.QualificationReserve `json:"qualification_reserve"`
	HostTotalBytes       uint64                           `json:"host_total_bytes"`
}

type expected struct {
	Resources         *expectedResources           `json:"resources,omitempty"`
	HostKernelRelease string                       `json:"host_kernel_release"`
	Profile           hostruntime.Profile          `json:"profile"`
	Node              string                       `json:"node"`
	Machine           string                       `json:"machine"`
	Boot              string                       `json:"boot"`
	Filesystem        string                       `json:"filesystem"`
	Device            uint64                       `json:"device"`
	Artifacts         hostruntime.RuntimeArtifacts `json:"artifacts"`
	From              int64                        `json:"from"`
	Until             int64                        `json:"until"`
}

// The two sides of the foreign key and generation binding are retained
// separately. An old accepted receipt need not be the current one.
type capture struct {
	Node                string              `json:"node"`
	Pool                string              `json:"pool"`
	Current             bool                `json:"current"`
	Active              bool                `json:"active"`
	Qualification       string              `json:"qualification"`
	Epoch               int64               `json:"epoch"`
	Generation          string              `json:"generation"`
	Observed            int64               `json:"observed"`
	Heartbeat           int64               `json:"heartbeat"`
	Deadline            int64               `json:"deadline"`
	Challenge           string              `json:"challenge"`
	Owner               string              `json:"owner"`
	ChallengeEpoch      int64               `json:"challenge_epoch"`
	ChallengeGeneration string              `json:"challenge_generation"`
	Issued              int64               `json:"issued"`
	Expires             int64               `json:"expires"`
	Accepted            int64               `json:"accepted"`
	ValidUntil          int64               `json:"valid_until"`
	ReceiptSHA          string              `json:"receipt_sha256"`
	Receipt             hostruntime.Receipt `json:"receipt"`
}

type request struct {
	Expected expected `json:"expected"`
	Capture  capture  `json:"capture"`
}

var identifier = regexp.MustCompile("^[0-9a-f]{32}$")

// Each pair comes from two clock_timestamp() calls in the same SQL
// statement. Allow one second of variation in this drill only. Bound
// every timestamp before subtraction, including the two future deadlines.
func validClockSamples(c capture) bool {
	for _, us := range []int64{c.Issued, c.Expires, c.Heartbeat, c.Observed, c.Accepted, c.Deadline, c.ValidUntil} {
		if us <= 0 || us > 253402300799999999 {
			return false
		}
	}
	challenge := c.Expires - c.Issued - 300_000_000
	qualification := c.ValidUntil - c.Accepted - 900_000_000
	return -1_000_000 <= challenge && challenge <= 1_000_000 &&
		-1_000_000 <= qualification && qualification <= 1_000_000
}

func valid(p expected, c capture) bool {
	r := c.Receipt
	if !identifier.MatchString(p.Node) || c.Node != p.Node || c.Owner != p.Node || c.Pool != "lab-android" || !c.Current || !c.Active ||
		c.Epoch < 1 || c.Epoch != c.ChallengeEpoch || c.Qualification != c.Challenge || c.Challenge != r.OperationID ||
		c.Generation != c.ChallengeGeneration || c.Generation != r.GenerationSHA256 || !r.ValidQualificationEvidence() {
		return false
	}
	// Check the CP's two-minute heartbeat, challenge and smoke windows at
	// capture time. Database timestamps are UTC Unix microseconds.
	if !validClockSamples(c) || p.From <= 0 || p.Until > 253402300799999999 || p.From > c.Issued || c.Issued >= c.Accepted || c.Accepted >= c.Expires ||
		c.Accepted-c.Issued >= 300_000_000 || c.Accepted > c.Observed || c.Observed > p.Until || c.Heartbeat > c.Observed || c.Heartbeat <= c.Observed-120_000_000 ||
		c.Deadline != c.ValidUntil || c.ValidUntil <= c.Observed || c.Observed-c.Accepted >= 900_000_000 ||
		r.StartedAt.Before(time.UnixMicro(c.Issued)) || r.CompletedAt.After(time.UnixMicro(c.Expires)) ||
		r.CompletedAt.After(time.UnixMicro(c.Accepted).Add(5*time.Second)) || r.CompletedAt.Sub(r.StartedAt) > 2*time.Minute {
		return false
	}
	// The CP checks that the receipt and its generation agree with each
	// other. Bind that digest independently to the reviewed fleet profile.
	if p.Profile.UID != 61001 || r.Evidence.RuntimeUID != p.Profile.UID ||
		r.ProfileSHA256 != p.Profile.QualificationLaneSHA256() ||
		(r.Evidence.Network.AllowRetry != nil && !p.Profile.QualificationAllowProbeRetry) {
		return false
	}
	g := r.HostGeneration
	// ValidQualificationEvidence checks the measured cgroups and executable.
	// Match the envelope to the independently pinned service and preflight.
	want, got := p.Resources, g.ResourceEnvelope
	if (want == nil) != (got == nil) {
		return false
	}
	if want != nil && (got.Policy != want.Policy || got.HostTotalBytes != want.HostTotalBytes ||
		got.Fleet != want.Fleet || got.QualificationReserve == nil || *got.QualificationReserve != want.QualificationReserve) {
		return false
	}
	// Installer preflight records /proc/sys/kernel/osrelease. The runtime
	// appends uname.Version after uname.Release with a single separator.
	// The guest kernel digest is a different field in Artifacts.
	release, build, ok := strings.Cut(g.Kernel, " ")
	if !ok || release == "" || release != p.HostKernelRelease || strings.TrimSpace(build) == "" {
		return false
	}
	shape := hostruntime.AndroidRuntimeShape()
	if !fsidentity.ValidUUID(p.Boot) || !fsidentity.ValidUUID(p.Filesystem) || p.Device == 0 ||
		g.MachineIDHash != p.Machine || g.BootID != p.Boot || g.WorkspaceFilesystemUUID != p.Filesystem || g.WorkspaceDevice != p.Device ||
		g.FilesystemType != 0x58465342 || p.Artifacts.Initrd == "" || p.Artifacts.Kernel != hostruntime.AndroidKernelSHA256 ||
		*g.Artifacts != p.Artifacts || g.RuntimeProfile == nil || *g.RuntimeProfile != shape || g.RuntimeProfileSHA256 != shape.SHA256() {
		return false
	}
	raw, err := json.Marshal(r)
	h := sha256.Sum256(raw)
	return err == nil && len(raw) <= 32768 && hex.EncodeToString(h[:]) == c.ReceiptSHA
}

func verify(src io.Reader, dst io.Writer) bool {
	const limit = 128 << 10
	raw, err := io.ReadAll(io.LimitReader(src, limit+1))
	var in request
	if err != nil || len(raw) > limit || json.Unmarshal(raw, &in) != nil {
		return false
	}
	// PostgreSQL JSONB changes object order. Reproduce the wrapper's sorted
	// encoding from the typed request without rounding 64-bit observations.
	typed, err := json.Marshal(in)
	if err != nil {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(typed))
	d.UseNumber()
	var fields any
	if d.Decode(&fields) != nil {
		return false
	}
	var canonical bytes.Buffer
	enc := json.NewEncoder(&canonical)
	enc.SetEscapeHTML(false)
	if enc.Encode(fields) != nil || !bytes.Equal(bytes.TrimSuffix(canonical.Bytes(), []byte("\n")), raw) || !valid(in.Expected, in.Capture) {
		return false
	}
	_, err = fmt.Fprintln(dst, in.Capture.ReceiptSHA)
	return err == nil
}

func main() {
	if len(os.Args) != 1 || !verify(os.Stdin, os.Stdout) {
		fmt.Fprintln(os.Stderr, "Android qualification review refused")
		os.Exit(1)
	}
}
