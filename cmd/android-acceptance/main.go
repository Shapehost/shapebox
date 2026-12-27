// android-acceptance runs the managed Android acceptance sequence (M6-01 cold
// readiness, M6-02/03/05 device, fork and exposure checks, and N checkpoint
// cycles for M0-10) against an installed control plane and one enrolled
// Android-capable node. See docs/runbooks/android-managed-acceptance.md.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/shapehost/shapebox/internal/androidacceptance"
	"github.com/shapehost/shapebox/internal/userclient"
	"golang.org/x/sys/unix"
)

// Config is the reviewed, credential-free run configuration file.
type Config struct {
	Origin             string   `json:"origin"`
	CAFile             string   `json:"ca_file"`
	Project            string   `json:"project"`
	TemplateID         string   `json:"template_id"`
	APK                string   `json:"apk"`
	APKSHA256          string   `json:"apk_sha256"`
	Cycles             int      `json:"cycles"`
	Observer           string   `json:"observer"`
	ObserverSHA256     string   `json:"observer_sha256"`
	OperatorEmail      string   `json:"operator_email"`
	ForeignEmail       string   `json:"foreign_email"`
	ExternalADBTargets []string `json:"external_adb_targets"`
	PreviewDisabled    bool     `json:"preview_disabled"`
	ReadinessTimeoutS  int      `json:"readiness_timeout_seconds"`
	SuspendDwellS      int      `json:"suspend_dwell_seconds"`
	ClockToleranceMS   int      `json:"clock_tolerance_ms"`
	// M604 is optional; when present the run adds the M6-04 steps for the
	// selected named app set.
	M604 *M604Config `json:"m6_04"`

	// observer holds the verified wrapper bytes; the run executes a private
	// copy of exactly these bytes, never the configured path.
	observer []byte
	// m604 holds the selected app set with its verified APK bytes.
	m604 *androidacceptance.M604
}

// M604Config names the app sets a reviewer approved and selects one per run.
// Only the selected set's APKs are read; every set is still shape-checked.
type M604Config struct {
	AppSet            string                 `json:"app_set"`
	AppSets           map[string][]AppConfig `json:"app_sets"`
	GraphicsSwipes    int                    `json:"graphics_swipes"`
	ConcurrentViewers int                    `json:"concurrent_viewers"`
}

// AppConfig is one pinned APK of a named app set.
type AppConfig struct {
	Name      string `json:"name"`
	Package   string `json:"package"`
	Kind      string `json:"kind"`
	APK       string `json:"apk"`
	APKSHA256 string `json:"apk_sha256"`
}

// maxAppAPK bounds one app set APK read.
const maxAppAPK = 16 << 20

func loadM604(m *M604Config) (*androidacceptance.M604, error) {
	if len(m.AppSets) == 0 || len(m.AppSets) > 16 {
		return nil, errors.New("config: m6_04.app_sets must name 1..16 sets")
	}
	for name, set := range m.AppSets {
		if !ident.MatchString(name) {
			return nil, errors.New("config: m6_04 app set names must be identifiers")
		}
		for _, a := range set {
			if !cleanAbs(a.APK) || !hex64.MatchString(a.APKSHA256) {
				return nil, fmt.Errorf("config: m6_04 app set %s needs absolute apk paths and apk_sha256 pins", name)
			}
		}
	}
	set, ok := m.AppSets[m.AppSet]
	if !ok {
		return nil, fmt.Errorf("config: m6_04.app_set %q is not one of app_sets", m.AppSet)
	}
	out := &androidacceptance.M604{AppSet: m.AppSet, GraphicsSwipes: m.GraphicsSwipes, ConcurrentViewers: m.ConcurrentViewers}
	for _, a := range set {
		apk, e := privateRead(a.APK, maxAppAPK)
		if e != nil {
			return nil, e
		}
		// Validate below compares these bytes with apk_sha256.
		out.Apps = append(out.Apps, androidacceptance.App{Name: a.Name, Package: a.Package, Kind: a.Kind, APK: apk, APKSHA256: a.APKSHA256})
	}
	if e := out.Validate(); e != nil {
		return nil, errors.New("config: " + e.Error())
	}
	return out, nil
}

// maxCycles keeps one run inside the client's durable request budget
// (userclient refuses a 1025th request record in one state directory): each
// cycle records suspend, resume and collect requests, plus about a dozen
// setup, fork and teardown requests per run.
const maxCycles = 300

var (
	hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
	ident = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
)

func cleanAbs(p string) bool { return filepath.IsAbs(p) && filepath.Clean(p) == p }

// privateRead reads a regular, single-linked file owned by this user that no
// other user can write.
func privateRead(path string, limit int64) ([]byte, error) {
	if !cleanAbs(path) {
		return nil, errors.New(path + ": absolute clean path required")
	}
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if e != nil {
		return nil, fmt.Errorf("%s: %w", path, e)
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st unix.Stat_t
	if e = unix.Fstat(fd, &st); e != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Mode&0022 != 0 || (st.Uid != uint32(os.Geteuid()) && st.Uid != 0) {
		return nil, errors.New(path + ": must be a regular single-linked file not writable by others")
	}
	data, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(data)) > limit {
		return nil, errors.New(path + ": unreadable or too large")
	}
	return data, nil
}

func loadConfig(path string) (Config, []byte, error) {
	var c Config
	raw, e := privateRead(path, 64<<10)
	if e != nil {
		return c, nil, e
	}
	// A repeated field or case alias must not override reviewed inputs.
	if e = jsonv2.Unmarshal(raw, &c, jsonv2.RejectUnknownMembers(true)); e != nil {
		return c, nil, errors.New("config: strict JSON object with known fields required")
	}
	switch {
	case !strings.HasPrefix(c.Origin, "https://"):
		return c, nil, errors.New("config: HTTPS origin required")
	case c.CAFile != "" && !cleanAbs(c.CAFile):
		return c, nil, errors.New("config: ca_file must be absolute")
	case !ident.MatchString(c.Project) || !ident.MatchString(c.TemplateID):
		return c, nil, errors.New("config: project and template_id required")
	case !hex64.MatchString(c.APKSHA256) || !hex64.MatchString(c.ObserverSHA256):
		return c, nil, errors.New("config: apk_sha256 and observer_sha256 pins required")
	case c.ReadinessTimeoutS < 0 || int64(c.ReadinessTimeoutS) > math.MaxInt64/int64(time.Second):
		return c, nil, errors.New("config: readiness_timeout_seconds must fit a nonnegative duration")
	case c.SuspendDwellS < 0 || int64(c.SuspendDwellS) > math.MaxInt64/int64(time.Second):
		return c, nil, errors.New("config: suspend_dwell_seconds must fit a nonnegative duration")
	case c.ClockToleranceMS < 0 || int64(c.ClockToleranceMS) > math.MaxInt64/int64(time.Millisecond):
		return c, nil, errors.New("config: clock_tolerance_ms must fit a nonnegative duration")
	case c.Cycles < 1 || c.Cycles > maxCycles:
		return c, nil, fmt.Errorf("config: cycles must be 1..%d (2 for M6 two-cycle, 100 for M0-10)", maxCycles)
	case c.OperatorEmail == "" || c.ForeignEmail == "" || c.OperatorEmail == c.ForeignEmail:
		return c, nil, errors.New("config: distinct operator_email and foreign_email required")
	case !androidacceptance.ValidADBTargets(c.ExternalADBTargets):
		return c, nil, errors.New("config: external_adb_targets must pair the server and device ports on IPv4 and IPv6 literals")
	}
	apk, e := privateRead(c.APK, 64<<20)
	if e != nil {
		return c, nil, e
	}
	if sum := sha256.Sum256(apk); hex.EncodeToString(sum[:]) != c.APKSHA256 {
		return c, nil, errors.New("config: APK differs from apk_sha256")
	}
	observer, e := privateRead(c.Observer, 16<<20)
	if e != nil {
		return c, nil, e
	}
	if sum := sha256.Sum256(observer); hex.EncodeToString(sum[:]) != c.ObserverSHA256 {
		return c, nil, errors.New("config: observer differs from observer_sha256")
	}
	c.observer = observer
	if c.M604 != nil {
		if c.m604, e = loadM604(c.M604); e != nil {
			return c, nil, e
		}
	}
	return c, apk, nil
}

// readPasswords reads exactly two lines (operator, foreign) from redirected
// standard input; a terminal is refused so passwords never echo.
func readPasswords(in *os.File) (string, string, error) {
	if _, e := unix.IoctlGetTermios(int(in.Fd()), ioctlGetTermios); e == nil {
		return "", "", errors.New("passwords must be redirected on standard input, not typed")
	}
	s := bufio.NewScanner(io.LimitReader(in, 4096))
	var lines []string
	for s.Scan() {
		lines = append(lines, s.Text())
	}
	if len(lines) != 2 || lines[0] == "" || lines[1] == "" {
		return "", "", errors.New("standard input must hold exactly two lines: operator password, foreign password")
	}
	return lines[0], lines[1], nil
}

// pinObserver writes the verified observer bytes to a new owner-only
// executable inside the fresh private state directory and returns its path.
func pinObserver(stateDir string, observer []byte) (string, error) {
	path := filepath.Join(stateDir, "observer")
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0500)
	if e != nil {
		return "", e
	}
	if _, e = f.Write(observer); e != nil {
		f.Close()
		return "", e
	}
	if e = f.Close(); e != nil {
		return "", e
	}
	return path, nil
}

// driverConfig maps the verified run configuration onto the driver's.
func driverConfig(cfg Config, apk []byte, keep bool) androidacceptance.Config {
	return androidacceptance.Config{Project: cfg.Project, TemplateID: cfg.TemplateID, APK: apk, APKSHA256: cfg.APKSHA256, Cycles: cfg.Cycles,
		ReadinessTimeout: time.Duration(cfg.ReadinessTimeoutS) * time.Second, SuspendDwell: time.Duration(cfg.SuspendDwellS) * time.Second,
		ClockTolerance: time.Duration(cfg.ClockToleranceMS) * time.Millisecond, ExternalADBTargets: cfg.ExternalADBTargets,
		PreviewDisabled: cfg.PreviewDisabled, KeepOnFailure: keep, M604: cfg.m604}
}

func revision() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		rev, dirty := "", ""
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				rev = s.Value
			case "vcs.modified":
				if s.Value == "true" {
					dirty = "+modified"
				}
			}
		}
		if rev != "" {
			return rev + dirty
		}
	}
	return "unknown"
}

type acceptanceSession struct {
	role   string
	client *userclient.Client
}

// Each acquired session gets one independent cleanup budget, even if the
// run was canceled or login failed after receiving a valid session.
func endSessions(ctx context.Context, sessions []acceptanceSession, report *androidacceptance.Report) error {
	var result error
	for _, s := range sessions {
		logout, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		err := s.client.Logout(logout)
		cancel()
		s.client.Close()
		observed := "logout acknowledged and local session cleared"
		id := "logout_" + s.role
		if err != nil {
			observed = "session cleanup unconfirmed"
			failure := id + ": " + observed
			result = errors.Join(result, errors.New(failure))
			if report != nil {
				report.Passed = false
				report.Failures = append(report.Failures, failure)
			}
		}
		if report != nil {
			report.FinishedAt = time.Now()
			report.Assertions = append(report.Assertions, androidacceptance.Assertion{
				ID: id, Scenario: "session cleanup", Expected: "server logout and local invalidation", Passed: err == nil, Observed: observed,
				AtSecond: report.FinishedAt.Sub(report.StartedAt).Seconds(),
			})
		}
	}
	return result
}

func run(args []string, stdin *os.File, stdout io.Writer) (result error) {
	if len(args) > 0 && args[0] == "review-clock" {
		return reviewClock(args[1:], stdin, stdout)
	}
	flags := flag.NewFlagSet("android-acceptance", flag.ContinueOnError)
	configPath := flags.String("config", "", "absolute private run configuration JSON")
	stateDir := flags.String("state-dir", "", "new absolute private directory for client sessions")
	outDir := flags.String("output", "", "new absolute directory for report.json, report.md and screenshots")
	keep := flags.Bool("keep-on-failure", false, "skip teardown after a failed step to retain state for investigation")
	readbackPath := flags.String("release-readback", "", "private offline Android release receipt")
	readbackPin := flags.String("release-readback-sha256", "", "independently retained release receipt digest")
	reviewPin := flags.String("review-sha256", "", "independent format 4 review digest")
	qualificationPath := flags.String("qualification-review", "", "private Android qualification comparison")
	qualificationPin := flags.String("qualification-review-sha256", "", "independently retained comparison digest")
	receiptPin := flags.String("qualification-receipt-sha256", "", "independently retained qualification receipt digest")
	if e := flags.Parse(args); e != nil {
		return e
	}
	if flags.NArg() != 0 || *configPath == "" || !cleanAbs(*stateDir) || !cleanAbs(*outDir) {
		return errors.New("--config, --state-dir and --output absolute paths are required")
	}
	cfg, apk, e := loadConfig(*configPath)
	if e != nil {
		return e
	}
	for _, d := range []string{*stateDir, *outDir} {
		if _, e = os.Lstat(d); !errors.Is(e, os.ErrNotExist) {
			return errors.New(d + ": must not exist; every run uses fresh state and output")
		}
	}
	var release releaseReadback
	var qualification qualificationReview
	bound := false
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "release-readback", "release-readback-sha256", "review-sha256",
			"qualification-review", "qualification-review-sha256", "qualification-receipt-sha256":
			bound = true
		}
	})
	if bound {
		if err := requireReleaseCoverage(cfg.m604); err != nil {
			return err
		}
		info, ok := debug.ReadBuildInfo()
		if !ok || !cleanAbs(*readbackPath) || !hex64.MatchString(*readbackPin) || !hex64.MatchString(*reviewPin) {
			return errReleaseReadback
		}
		raw, err := privateRead(*readbackPath, 4096)
		if err != nil {
			return errReleaseReadback
		}
		release, err = verifyReleaseReadback(raw, *readbackPin, *reviewPin, cfg.Cycles, info)
		if err != nil {
			return err
		}
		if !cleanAbs(*qualificationPath) || !hex64.MatchString(*qualificationPin) || !hex64.MatchString(*receiptPin) {
			return errQualificationReview
		}
		raw, err = privateRead(*qualificationPath, 4096)
		if err != nil {
			return errQualificationReview
		}
		qualification, err = verifyQualificationReview(raw, *qualificationPin, *receiptPin, release)
		if err != nil {
			return err
		}
		if err := verifyReleaseProbe(cfg.APKSHA256); err != nil {
			return err
		}
	}
	operatorPassword, foreignPassword, e := readPasswords(stdin)
	if e != nil {
		return e
	}
	if e = os.Mkdir(*outDir, 0700); e != nil {
		return e
	}
	if e = os.Mkdir(*stateDir, 0700); e != nil {
		return e
	}
	// Execute a private copy of the hash-verified wrapper so the configured
	// file cannot be swapped between verification and any later invocation.
	observerPath, e := pinObserver(*stateDir, cfg.observer)
	if e != nil {
		return e
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var sessions []acceptanceSession
	defer func() {
		if len(sessions) > 0 {
			result = errors.Join(result, endSessions(ctx, sessions, nil))
		}
	}()
	open := func(sub, email, password string) (*userclient.Client, error) {
		c, e := userclient.Open(userclient.Config{Origin: cfg.Origin, StateDirectory: filepath.Join(*stateDir, sub), CAFile: cfg.CAFile})
		if e != nil {
			return nil, e
		}
		login, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		e = c.Login(login, email, password)
		if e == nil || !c.LoginExpiresAt().IsZero() {
			sessions = append(sessions, acceptanceSession{sub, c})
		} else {
			c.Close()
		}
		if e != nil {
			return nil, fmt.Errorf("%s login: %w", sub, e)
		}
		return c, nil
	}
	operator, e := open("operator", cfg.OperatorEmail, operatorPassword)
	if e != nil {
		return e
	}
	foreign, e := open("foreign", cfg.ForeignEmail, foreignPassword)
	if e != nil {
		return e
	}
	var id [16]byte
	rand.Read(id[:])
	runID := "android-accept-" + hex.EncodeToString(id[:6])
	identity := map[string]string{"origin": cfg.Origin, "project": cfg.Project, "template_id": cfg.TemplateID, "apk_sha256": cfg.APKSHA256, "observer_sha256": cfg.ObserverSHA256, "driver_revision": revision()}
	if release.Version == 1 {
		identity["release_readback_sha256"] = *readbackPin
		identity["release_review_sha256"] = release.Review
		identity["reviewed_control_plane_sha256"] = release.ControlPlane
		identity["reviewed_root_sha256"] = release.Root
		identity["reviewed_data_disk_sha256"] = release.Data
		identity["reviewed_guest_agent_sha256"] = release.Agent
		identity["qualification_review_sha256"] = *qualificationPin
		identity["qualification_capture_sha256"] = qualification.Capture
		identity["qualification_receipt_sha256"] = qualification.Receipt
		identity["reviewed_initrd_sha256"] = qualification.Initrd
	}
	d := androidacceptance.Driver{
		API:      androidacceptance.ClientAPI{C: operator, Project: cfg.Project, RequireFreshLaunch: release.Version == 1},
		Foreign:  androidacceptance.ClientForeign{C: foreign},
		Observer: androidacceptance.ExternalObserver{Path: observerPath},
		Ports:    androidacceptance.NetProber{},
		RunID:    runID,
		Identity: identity,
		Config:   driverConfig(cfg, apk, *keep),
		Evidence: func(name string, data []byte) error {
			p := filepath.Join(*outDir, filepath.FromSlash(name))
			if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
				return e
			}
			return os.WriteFile(p, data, 0600)
		},
	}
	d.Config.ExpectedTargetSHA256 = qualification.Target
	report := d.Run(ctx)
	acquired := sessions
	sessions = nil
	cleanup := endSessions(ctx, acquired, report)
	if cleanup != nil {
		defer func() { result = errors.Join(result, cleanup) }()
	}
	encoded, e := json.MarshalIndent(report, "", "  ")
	if e != nil {
		return e
	}
	if e = os.WriteFile(filepath.Join(*outDir, "report.json"), append(encoded, '\n'), 0600); e != nil {
		return e
	}
	if e = os.WriteFile(filepath.Join(*outDir, "report.md"), []byte(report.Markdown()), 0600); e != nil {
		return e
	}
	fmt.Fprintf(stdout, "run %s passed=%t assertions=%d failures=%d cycles=%d report=%s\n", report.RunID, report.Passed, len(report.Assertions), len(report.Failures), len(report.Cycles), filepath.Join(*outDir, "report.json"))
	if !report.Passed {
		return errors.New("acceptance failed; see report failures")
	}
	return nil
}

func main() {
	if e := run(os.Args[1:], os.Stdin, os.Stdout); e != nil {
		fmt.Fprintln(os.Stderr, "android-acceptance:", e)
		os.Exit(1)
	}
}
