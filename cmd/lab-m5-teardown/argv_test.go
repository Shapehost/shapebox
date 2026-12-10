package main

// End-to-end argument tests (M-D resume, 1 December): M-D's r4 (dd5c5150…)
// refused its own w5ppp-i5 plan at argument parsing ("plan requires
// --accepted-boot-id"), because main.go required the M-C post-reset pair for
// every --abandon while AcceptBoot refused it for every shape without a
// post-reset form. The earlier tests only checked refusals. These run the
// exact argv each shape's teardown-run.sh composed (and, for the bound shape,
// the argv composed from teardown-run.sh as it is now) through run() into a
// fake tree, and through the real main() in a child process, and require that
// parsing passes and the run reaches the plan (or apply) stage.

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/m3teardown"
)

const (
	// mainEnv makes the test binary run the command's real main() (TestMain).
	mainEnv = "LAB_M5_TEARDOWN_TEST_MAIN"
	// shapeEnv names the abandon shape (a shapes key) bound before main().
	shapeEnv = "LAB_M5_TEARDOWN_TEST_SHAPE"

	// coldBoot stands for the coordinator-accepted boot of M-C's post-reset
	// shape (canonical v4, neither retired nor the installation boot).
	coldBoot     = "5f0e3c1a-7b2d-4e8f-9a6b-1c2d3e4f5a6b"
	acceptanceSH = "4c1d2f9e8b7a6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d"
	lossSH       = "7e2a9c4b1d0f8e3a6c5b4d2e1f0a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a"
	manifestSH   = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	// vmctlSH stands for the staged step-03 vmctl's pin (teardown-run.sh
	// VMCTL_SHA) while the payload holds the pins PR's placeholder.
	vmctlSH = "5e1f0a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f"
)

func TestMain(m *testing.M) {
	if os.Getenv(mainEnv) == "1" {
		if k := os.Getenv(shapeEnv); k != "" {
			s, ok := shapeByKey(k)
			if !ok {
				os.Stderr.WriteString("unknown test shape " + k + "\n")
				os.Exit(9)
			}
			if s.inst != nil {
				m3teardown.CurrentM5Abandon = s.inst
			}
		}
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// shape is one teardown binding: the success path (inst nil) or an abandon
// shape, with the run inputs its teardown-run.sh passed.
type shape struct {
	key  string
	inst *m3teardown.Installation
	// cold: the accepted-boot pair; loss: also the loss decision.
	cold, loss bool
}

// shapes: the success path, M-A's w3c-f4, M-B's w5-i2, M-C's w3pp-e4 and the
// two forms of its post-reset w3pp-e4-cold (the attach route r4 bc5c119c
// bound; the accept-loss route MC-R r4 applied), and M-D's w5ppp-i5.
var shapes = []shape{
	{key: "success"},
	{key: "w3c-f4", inst: m3teardown.InstallM5W3cAbandon},
	{key: "w5-i2", inst: m3teardown.InstallM5W5Abandon},
	{key: "w3pp-e4", inst: m3teardown.InstallM5W3ppAbandon},
	{key: "w3pp-e4-cold-attach", inst: m3teardown.InstallM5W3ppColdAttachAbandon, cold: true},
	{key: "w3pp-e4-cold", inst: m3teardown.InstallM5W3ppColdAbandon, cold: true, loss: true},
	{key: "w5ppp-i5", inst: m3teardown.InstallM5W5pppAbandon},
}

func shapeByKey(k string) (shape, bool) {
	for _, s := range shapes {
		if s.key == k {
			return s, true
		}
	}
	return shape{}, false
}

func (s shape) name() string {
	if s.inst == nil {
		return ""
	}
	return s.inst.M5.Abandon.Name
}

// bind makes s the command's bound abandon shape for the test.
func bind(t *testing.T, s shape) {
	t.Helper()
	prev := m3teardown.CurrentM5Abandon
	t.Cleanup(func() {
		m3teardown.CurrentM5Abandon = prev
		m3teardown.Use(m3teardown.Current)
	})
	if s.inst != nil {
		m3teardown.CurrentM5Abandon = s.inst
	}
}

// inputs is the argv tail each shape's teardown-run.sh composed after the
// mode's own flags: nothing (success path), --abandon NAME (w3c-f4, w5-i2,
// w3pp-e4, w5ppp-i5), plus the accepted-boot pair (the attach route, r4
// bc5c119c's payload) and the loss decision (the accept-loss route).
func (s shape) inputs() []string {
	if s.inst == nil {
		return nil
	}
	a := []string{"--abandon", s.name()}
	if s.cold {
		a = append(a, "--accepted-boot-id", coldBoot, "--boot-acceptance-sha256", acceptanceSH)
	}
	if s.loss {
		a = append(a, "--loss-decision-sha256", lossSH)
	}
	return a
}

// boot is the --boot-id the payload passed: the accepted boot for the
// post-reset shape (BOOT=$ACCEPTED_BOOT), the installation boot otherwise.
func (s shape) boot() string {
	if s.cold {
		return coldBoot
	}
	if s.inst == nil {
		return m3teardown.CurrentM5.BootID
	}
	return s.inst.BootID
}

func (s shape) planArgv() []string { return s.planArgvWith(vmctlSH) }

// planArgvWith is the plan argv with the given staged-vmctl pin: the success
// path's payload passes --vmctl-sha256 (the W6 resume, TakesStagedVMCTL);
// no abandon shape's payload ever did.
func (s shape) planArgvWith(vmctl string) []string {
	rev, db := "revoked", "drop" // the abandon decisions (M-A, kept since)
	a := []string{"plan", "--boot-id", s.boot(), "--revocation", rev, "--database", db}
	if s.inst == nil {
		a = append(a, "--vmctl-sha256", vmctl)
	}
	return append(a, s.inputs()...)
}

func (s shape) applyArgv() []string {
	return append([]string{"apply", "--manifest-sha256", manifestSH}, s.inputs()...)
}

// errHostReached is the fake host's first answer: plan got past every
// argument and decision check, prepared its state and asked for the host's
// identity.
var errHostReached = errors.New("fake host: plan reached the host identity check")

type stubHost struct{ m3teardown.Host }

func (stubHost) Identity(context.Context) (m3teardown.HostIdentity, error) {
	return m3teardown.HostIdentity{}, errHostReached
}

// fakeTree replaces newEnv with a fake tree holding only the bound
// installation's root 0700 stage; *reached reports whether run called it
// (that is, whether every argument check passed).
func fakeTree(t *testing.T) *bool {
	t.Helper()
	root := t.TempDir()
	reached := new(bool)
	prev := newEnv
	t.Cleanup(func() { newEnv = prev })
	newEnv = func() (*m3teardown.Env, error) {
		*reached = true
		stage := filepath.Join(root, m3teardown.Stage)
		if err := os.MkdirAll(stage, 0o700); err != nil {
			return nil, err
		}
		if err := os.Chmod(stage, 0o700); err != nil {
			return nil, err
		}
		return &m3teardown.Env{Root: root, RootUID: uint32(os.Getuid()), RootGID: uint32(os.Getgid()), Host: stubHost{}}, nil
	}
	return reached
}

// pending is the success path's refusal in Plan and Apply while the bound
// W2⁗ install's W3⁗-W5⁗ values are pending (until the r4 pin PR after W5⁗).
func pending(s shape) bool {
	return s.inst == nil && len(m3teardown.CurrentM5.M5.Pending) != 0
}

// requirePlanStage: argv parsed, and plan ran into the fake tree: it printed
// the bound allowlist and stopped only at the host's identity (or, for the
// success path with pending values, at Plan's pending refusal).
func requirePlanStage(t *testing.T, s shape, argv []string) {
	t.Helper()
	reached := fakeTree(t)
	var out bytes.Buffer
	err := run(argv, &out)
	if !*reached {
		t.Fatalf("%s %v: refused before the plan stage: %v", s.key, argv, err)
	}
	if pending(s) {
		if err == nil || !strings.Contains(err.Error(), "still pending") {
			t.Fatalf("%s %v: %v, want the plan stage's pending refusal", s.key, argv, err)
		}
	} else if !errors.Is(err, errHostReached) {
		t.Fatalf("%s %v: %v, want plan to reach the host identity check", s.key, argv, err)
	}
	text := out.String()
	if !strings.Contains(text, "installation: ") {
		t.Fatalf("%s: plan printed no allowlist:\n%s", s.key, text)
	}
	if s.inst != nil && !strings.Contains(text, "ABANDON "+s.name()) {
		t.Fatalf("%s: plan's allowlist does not name ABANDON %s:\n%s", s.key, s.name(), text)
	}
	if s.inst == nil && strings.Contains(text, "ABANDON") {
		t.Fatalf("success path plan printed an abandon allowlist:\n%s", text)
	}
}

// requireApplyStage: argv parsed, and apply ran into the fake tree up to
// reading the reviewed manifest (none in the fake tree).
func requireApplyStage(t *testing.T, s shape, argv []string) {
	t.Helper()
	reached := fakeTree(t)
	err := run(argv, &bytes.Buffer{})
	if !*reached {
		t.Fatalf("%s %v: refused before the apply stage: %v", s.key, argv, err)
	}
	want := "manifest.json"
	if pending(s) {
		want = "still pending"
	}
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("%s %v: %v, want apply to reach %q", s.key, argv, err, want)
	}
}

// requireRefusedBeforeHost: the argv refuses with want, before newEnv.
func requireRefusedBeforeHost(t *testing.T, s shape, argv []string, want string) {
	t.Helper()
	reached := fakeTree(t)
	err := run(argv, &bytes.Buffer{})
	if *reached || err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("%s %v: got %v (host reached %v), want a refusal %q before any host access", s.key, argv, err, *reached, want)
	}
}

func without(argv []string, names ...string) []string {
	out := []string{}
	for i := 0; i < len(argv); i++ {
		drop := false
		for _, n := range names {
			if argv[i] == n {
				drop = true
			}
		}
		if drop {
			i++ // and its value
			continue
		}
		out = append(out, argv[i])
	}
	return out
}

// TestEveryShapeParsesItsPayloadArgv: for every shape, the plan and apply
// argv its teardown-run.sh composed parse and reach the plan and apply
// stages; the accepted-boot pair and the loss decision are required exactly
// where TakesAcceptedBoot and TakesLossDecision say, and refused everywhere
// else, before any host access.
func TestEveryShapeParsesItsPayloadArgv(t *testing.T) {
	for _, s := range shapes {
		t.Run(s.key, func(t *testing.T) {
			bind(t, s)
			requirePlanStage(t, s, s.planArgv())
			requireApplyStage(t, s, s.applyArgv())
			// The one rule: what the command requires is what AcceptBoot
			// and AcceptLoss accept.
			if s.inst != nil {
				m3teardown.Use(s.inst)
			} else {
				m3teardown.Use(m3teardown.CurrentM5)
			}
			if m3teardown.TakesAcceptedBoot() != s.cold || m3teardown.TakesLossDecision() != s.loss {
				t.Fatalf("%s: TakesAcceptedBoot %v TakesLossDecision %v, want %v %v", s.key, m3teardown.TakesAcceptedBoot(), m3teardown.TakesLossDecision(), s.cold, s.loss)
			}
			pair := []string{"--accepted-boot-id", coldBoot, "--boot-acceptance-sha256", acceptanceSH}
			loss := []string{"--loss-decision-sha256", lossSH}
			for _, argv := range [][]string{s.planArgv(), s.applyArgv()} {
				switch {
				case !s.cold:
					// Shapes on their pinned boot: the pair and the loss
					// decision refuse, each through its Accept function.
					requireRefusedBeforeHost(t, s, append(append([]string(nil), argv...), pair...), "an accepted boot is an input of the post-reset shape only")
					requireRefusedBeforeHost(t, s, append(append([]string(nil), argv...), loss...), "a loss decision is an input of the accept-loss route of the post-reset shape only")
					requireRefusedBeforeHost(t, s, append(append([]string(nil), argv...), pair[:2]...), "go together")
				default:
					requireRefusedBeforeHost(t, s, without(argv, "--accepted-boot-id", "--boot-acceptance-sha256", "--loss-decision-sha256"), argv[0]+" requires --accepted-boot-id")
					requireRefusedBeforeHost(t, s, without(argv, "--boot-acceptance-sha256"), "go together")
					if s.loss {
						requireRefusedBeforeHost(t, s, without(argv, "--loss-decision-sha256"), argv[0]+" requires --loss-decision-sha256")
					} else {
						requireRefusedBeforeHost(t, s, append(append([]string(nil), argv...), loss...), "(its read-only attach route)")
					}
				}
			}
			// Allowlist takes none of the run inputs, for every shape.
			allow := append([]string{"allowlist"}, s.inputs()...)
			if s.cold {
				requireRefusedBeforeHost(t, s, allow, "allowlist does not accept --accepted-boot-id")
			} else if err := run(allow, &bytes.Buffer{}); err != nil {
				t.Fatalf("%s %v: %v", s.key, allow, err)
			}
		})
	}
}

// payloadArgv composes the plan and apply argv exactly as
// scripts/lab/m5_lab02/teardown-run.sh does, from the script's own text: its
// BOOT= line and its two exec lines. Since the W6 r4 pin PR (REV_S5 step 13)
// the payload composes no abandon shape: it refuses ABANDON (M-D is applied
// and its boot retired), and it has no ABANDON_ARGS. Any token it does not
// know fails the test, so a change to the payload's composition must change
// this test with it.
func payloadArgv(t *testing.T, rev, db string) (plan, apply []string) {
	t.Helper()
	b, err := os.ReadFile("../../scripts/lab/m5_lab02/teardown-run.sh")
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	one := func(re string) []string {
		t.Helper()
		m := regexp.MustCompile(re).FindAllStringSubmatch(text, -1)
		if len(m) != 1 {
			t.Fatalf("teardown-run.sh: %d matches of %s, want 1", len(m), re)
		}
		return m[0]
	}
	if strings.Contains(text, "ABANDON_ARGS") || strings.Contains(text, "--abandon") ||
		!strings.Contains(text, "\n[ -z \"${ABANDON+set}\" ] || refuse ") {
		t.Fatal("teardown-run.sh: the success-path payload must refuse ABANDON and compose no --abandon")
	}
	vmctl := one(`(?m)^VMCTL_SHA='([^'\n]*)'$`)[1]
	if vmctl == "<pinned at merge>" {
		vmctl = vmctlSH
	}
	vars := map[string][]string{
		`"$VMCTL_SHA"`:    {vmctl},
		`"$BOOT"`:         {one(`(?m)^BOOT=([0-9a-f-]{36})$`)[1]},
		`"$REVOCATION"`:   {rev},
		`"$DATABASE"`:     {db},
		`"$MANIFEST_SHA"`: {manifestSH},
	}
	expand := func(tokens []string) []string {
		t.Helper()
		out := []string{}
		for _, tok := range tokens {
			if v, ok := vars[tok]; ok {
				out = append(out, v...)
				continue
			}
			if strings.ContainsAny(tok, `$"'`+"`") {
				t.Fatalf("teardown-run.sh: unknown token %s", tok)
			}
			out = append(out, tok)
		}
		return out
	}
	plan = expand(strings.Fields(one(`(?m)^  exec "\$T" (plan [^\n]*)$`)[1]))
	apply = expand(strings.Fields(one(`(?m)^exec "\$T" (apply [^\n]*)$`)[1]))
	return plan, apply
}

// TestPayloadArgvReachesThePlanStage: the argv teardown-run.sh composes now,
// for ACTION=plan and ACTION=apply and each M5-H7/M5-H8 decision pair,
// parses and reaches the plan and apply stages of the bound installation.
// This is the check M-D's r4 lacked. Since the W6 r4 pin PR (REV_S5 step 13)
// the payload is the success path's only, on the W2⁗ install's boot, and
// nothing is pending: plan reaches the host identity check and apply the
// reviewed manifest. The abandon shapes' own argv stay covered by
// TestEveryShapeParsesItsPayloadArgv.
func TestPayloadArgvReachesThePlanStage(t *testing.T) {
	success, _ := shapeByKey("success")
	// The payloads name the boot of the binding a reviewed pin last staged r4
	// for: CurrentM5's once nothing is pending, until then the abandon
	// binding's (TestM5PayloadsNameTheStageOnlyOncePinned). From REV_S5 step 9
	// that was M-D's c1613882… while the W2⁗ install's W3⁗-W5⁗ values were
	// pending; the r4 pin PR after W5⁗ moved BOOT= to 629495c4…, and this
	// check binds the success path's own boot again.
	pinned := m3teardown.CurrentM5
	if len(m3teardown.CurrentM5.M5.Pending) != 0 {
		pinned = m3teardown.CurrentM5Abandon
	}
	for _, d := range [][2]string{{"revoked", "drop"}, {"not-reached", "keep"}, {"revoked", "keep"}, {"not-reached", "drop"}} {
		plan, apply := payloadArgv(t, d[0], d[1])
		if len(plan) != 9 || plan[7] != "--vmctl-sha256" {
			t.Fatalf("teardown-run.sh's success-path plan argv %q passes no staged vmctl pin", plan)
		}
		if want := success.planArgvWith(plan[8]); d == [2]string{"revoked", "drop"} && strings.Join(plan, " ") != strings.Join(want, " ") {
			t.Fatalf("teardown-run.sh's success-path plan argv %q, want %q", plan, want)
		}
		if want := success.applyArgv(); strings.Join(apply, " ") != strings.Join(want, " ") {
			t.Fatalf("teardown-run.sh's success-path apply argv %q, want %q", apply, want)
		}
		if plan[0] != "plan" || len(plan) != 9 || plan[2] != pinned.BootID || plan[4] != d[0] || plan[6] != d[1] || apply[0] != "apply" || len(apply) != 3 {
			t.Fatalf("teardown-run.sh's success-path argv %q %q", plan, apply)
		}
		requirePlanStage(t, success, plan)
		requireApplyStage(t, success, apply)
	}
}

// parseRefusals are run()'s argument refusals: a child whose error carries
// one of them refused at parsing.
var parseRefusals = []string{"usage:", "invalid arguments", "unknown mode", " requires --", " does not accept --", "go together",
	"--abandon must name", "an accepted boot is an input", "a loss decision is an input", "--database must be keep or drop",
	"a staged vmctl is an input", "plan requires the staged vmctl", "is the installed release's vmctl"}

// TestBuiltCommandParsesEveryPayloadArgv runs the real main() of this
// command in a child process (the test binary re-executed, TestMain) with
// each shape's payload argv, and with the argv composed from teardown-run.sh
// now (the success path's, on the W2⁗ install's boot). Every child must
// refuse only after argument parsing: "root required" at the host adapter
// when not root; as root (the lab-host runner), Plan or Apply on "/" refusing
// at the absent /opt/agents-cloud-lab stage (nothing is pending since the W6
// r4 pin PR), before any write. As root the test refuses to
// run where /opt/agents-cloud-lab exists (a lab host).
// retiredHostMode: since the on-host rename (rename slice R8) the product
// layout is no longer the frozen one, so the real-host adapter always refuses
// (legacylayout.TestProductLayoutLeftTheFrozenOne).
const retiredHostMode = true

func TestBuiltCommandParsesEveryPayloadArgv(t *testing.T) {
	root := os.Geteuid() == 0
	if root {
		if _, err := os.Lstat("/opt/agents-cloud-lab"); !errors.Is(err, os.ErrNotExist) {
			t.Skip("root on a host with /opt/agents-cloud-lab: the real command would plan against it")
		}
	}
	type c struct {
		s    shape
		argv []string
	}
	cases := []c{}
	for _, s := range shapes {
		cases = append(cases, c{s, s.planArgv()}, c{s, s.applyArgv()})
	}
	success, _ := shapeByKey("success")
	for _, d := range [][2]string{{"revoked", "drop"}, {"not-reached", "keep"}} {
		plan, apply := payloadArgv(t, d[0], d[1])
		cases = append(cases, c{success, plan}, c{success, apply})
	}
	for _, k := range cases {
		cmd := exec.Command(os.Args[0], k.argv...)
		cmd.Env = append(os.Environ(), mainEnv+"=1", shapeEnv+"="+k.s.key)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 {
			t.Fatalf("%s %v: %v, want exit 1 after parsing\nstdout:\n%s\nstderr:\n%s", k.s.key, k.argv, err, stdout.String(), stderr.String())
		}
		msg := stderr.String()
		if !strings.HasPrefix(msg, "lab-m5-teardown: ") || strings.Count(msg, "\n") != 1 {
			t.Fatalf("%s %v: stderr %q", k.s.key, k.argv, msg)
		}
		for _, p := range parseRefusals {
			if strings.Contains(msg, p) {
				t.Fatalf("%s %v: refused at argument parsing: %s", k.s.key, k.argv, msg)
			}
		}
		switch {
		case !root:
			if msg != "lab-m5-teardown: root required\n" && msg != "lab-m5-teardown: Linux lab host required\n" {
				t.Fatalf("%s %v: %q, want the host adapter's refusal after parsing", k.s.key, k.argv, msg)
			}
		case retiredHostMode:
			// The on-host rename (rename slice R8) retired the in-tree real-host
			// mode: the adapter refuses on the frozen layout right after parsing
			// (legacylayout.Check). The pinned binaries keep the paths below.
			if !strings.Contains(msg, "on-host layout no longer matches the frozen agents-cloud layout") {
				t.Fatalf("%s %v: %q, want the frozen-layout refusal after parsing", k.s.key, k.argv, msg)
			}
		case pending(k.s):
			if !strings.Contains(msg, "still pending") {
				t.Fatalf("%s %v: %q, want the pending refusal", k.s.key, k.argv, msg)
			}
		default:
			if !strings.Contains(msg, "/opt/agents-cloud-lab") {
				t.Fatalf("%s %v: %q, want the absent stage's refusal", k.s.key, k.argv, msg)
			}
			if k.argv[0] == "plan" && k.s.inst != nil && !strings.Contains(stdout.String(), "ABANDON "+k.s.name()) {
				t.Fatalf("%s %v: plan printed no ABANDON allowlist:\n%s", k.s.key, k.argv, stdout.String())
			}
			// The success path got past the pending values (nothing is
			// pending since the W6 r4 pin PR) and printed its own allowlist.
			if k.argv[0] == "plan" && k.s.inst == nil && (!strings.Contains(stdout.String(), "installation: "+m3teardown.CurrentM5.Name+"\n") || strings.Contains(stdout.String(), "ABANDON")) {
				t.Fatalf("%s %v: plan printed no success-path allowlist:\n%s", k.s.key, k.argv, stdout.String())
			}
		}
	}
}

// TestStagedVMCTLPinIsPlanOnly: the staged step-03 vmctl's pin is a plan
// input of the success path only (TakesStagedVMCTL, the W6 resume): plan
// without it, apply or allowlist with it, an abandon shape with it, a value
// that is not 64 lowercase hex digits and the installed release's vmctl all
// refuse at argument parsing, before any host access (Plan's own
// CheckStagedVMCTLPin refusal of a record binding is in m3teardown's tests).
func TestStagedVMCTLPinIsPlanOnly(t *testing.T) {
	success, _ := shapeByKey("success")
	bind(t, success)
	m3teardown.Use(m3teardown.CurrentM5)
	if !m3teardown.TakesStagedVMCTL() {
		t.Fatal("the success path takes no staged vmctl")
	}
	plan := success.planArgv()
	requirePlanStage(t, success, plan)
	requireRefusedBeforeHost(t, success, without(plan, "--vmctl-sha256"), "plan requires --vmctl-sha256")
	requireRefusedBeforeHost(t, success, append(success.applyArgv(), "--vmctl-sha256", vmctlSH), "apply does not accept --vmctl-sha256")
	requireRefusedBeforeHost(t, success, []string{"allowlist", "--vmctl-sha256", vmctlSH}, "allowlist does not accept --vmctl-sha256")
	for v, want := range map[string]string{
		vmctlSH[:63]:                     "plan requires the staged vmctl's SHA-256",
		strings.ToUpper(vmctlSH):         "plan requires the staged vmctl's SHA-256",
		"":                               "plan requires the staged vmctl's SHA-256",
		m3teardown.CurrentM5.VMCTLSHA256: "is the installed release's vmctl",
	} {
		requireRefusedBeforeHost(t, success, success.planArgvWith(v), want)
	}
	for _, s := range shapes {
		if s.inst == nil {
			continue
		}
		t.Run(s.key, func(t *testing.T) {
			bind(t, s)
			argv := append(s.planArgv(), "--vmctl-sha256", vmctlSH)
			requireRefusedBeforeHost(t, s, argv, "plan does not accept --vmctl-sha256")
		})
	}
}
