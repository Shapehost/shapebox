// android-acceptance runs the managed Android acceptance sequence (M6-01 cold
// readiness, M6-02/03/05 device, fork and exposure checks, and N checkpoint
// cycles for M0-10) against an installed control plane and one enrolled
// Android-capable node. See docs/runbooks/android-managed-acceptance.md.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/ccycv/agents-cloud/internal/androidacceptance"
	"github.com/ccycv/agents-cloud/internal/userclient"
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

	// observer holds the verified wrapper bytes; the run executes a private
	// copy of exactly these bytes, never the configured path.
	observer []byte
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
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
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
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e = d.Decode(&c); e != nil || d.Decode(&struct{}{}) != io.EOF {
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
	case c.Cycles < 1 || c.Cycles > maxCycles:
		return c, nil, fmt.Errorf("config: cycles must be 1..%d (2 for M6 two-cycle, 100 for M0-10)", maxCycles)
	case c.OperatorEmail == "" || c.ForeignEmail == "" || c.OperatorEmail == c.ForeignEmail:
		return c, nil, errors.New("config: distinct operator_email and foreign_email required")
	case len(c.ExternalADBTargets) == 0:
		return c, nil, errors.New("config: at least one external_adb_targets host:port required")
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

func run(args []string, stdin *os.File, stdout io.Writer) error {
	flags := flag.NewFlagSet("android-acceptance", flag.ContinueOnError)
	configPath := flags.String("config", "", "absolute private run configuration JSON")
	stateDir := flags.String("state-dir", "", "new absolute private directory for client sessions")
	outDir := flags.String("output", "", "new absolute directory for report.json, report.md and screenshots")
	keep := flags.Bool("keep-on-failure", false, "skip teardown after a failed step to retain state for investigation")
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
	open := func(sub, email, password string) (*userclient.Client, error) {
		c, e := userclient.Open(userclient.Config{Origin: cfg.Origin, StateDirectory: filepath.Join(*stateDir, sub), CAFile: cfg.CAFile})
		if e != nil {
			return nil, e
		}
		login, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		if e = c.Login(login, email, password); e != nil {
			c.Close()
			return nil, fmt.Errorf("%s login: %w", sub, e)
		}
		return c, nil
	}
	operator, e := open("operator", cfg.OperatorEmail, operatorPassword)
	if e != nil {
		return e
	}
	defer operator.Close()
	foreign, e := open("foreign", cfg.ForeignEmail, foreignPassword)
	if e != nil {
		return e
	}
	defer foreign.Close()
	var id [16]byte
	rand.Read(id[:])
	runID := "android-accept-" + hex.EncodeToString(id[:6])
	d := androidacceptance.Driver{
		API:      androidacceptance.ClientAPI{C: operator, Project: cfg.Project},
		Foreign:  androidacceptance.ClientForeign{C: foreign},
		Observer: androidacceptance.ExternalObserver{Path: observerPath},
		Ports:    androidacceptance.NetProber{},
		RunID:    runID,
		Identity: map[string]string{"origin": cfg.Origin, "project": cfg.Project, "template_id": cfg.TemplateID, "apk_sha256": cfg.APKSHA256, "observer_sha256": cfg.ObserverSHA256, "driver_revision": revision()},
		Config: androidacceptance.Config{Project: cfg.Project, TemplateID: cfg.TemplateID, APK: apk, APKSHA256: cfg.APKSHA256, Cycles: cfg.Cycles,
			ReadinessTimeout: time.Duration(cfg.ReadinessTimeoutS) * time.Second, SuspendDwell: time.Duration(cfg.SuspendDwellS) * time.Second,
			ClockTolerance: time.Duration(cfg.ClockToleranceMS) * time.Millisecond, ExternalADBTargets: cfg.ExternalADBTargets,
			PreviewDisabled: cfg.PreviewDisabled, KeepOnFailure: *keep},
		Evidence: func(name string, data []byte) error {
			p := filepath.Join(*outDir, filepath.FromSlash(name))
			if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
				return e
			}
			return os.WriteFile(p, data, 0600)
		},
	}
	report := d.Run(ctx)
	encoded, _ := json.MarshalIndent(report, "", "  ")
	if e = os.WriteFile(filepath.Join(*outDir, "report.json"), append(encoded, '\n'), 0600); e != nil {
		return e
	}
	if e = os.WriteFile(filepath.Join(*outDir, "report.md"), []byte(report.Markdown()), 0600); e != nil {
		return e
	}
	// Invalidate both sessions server-side; the state directory then holds no live credential.
	for _, c := range []*userclient.Client{operator, foreign} {
		logout, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		if e := c.Logout(logout); e != nil {
			fmt.Fprintln(os.Stderr, "android-acceptance: logout failed; remove the state directory after review:", e)
		}
		cancel()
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
