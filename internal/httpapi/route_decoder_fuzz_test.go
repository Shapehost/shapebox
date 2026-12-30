package httpapi

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/guestexec"
	"github.com/shapehost/shapebox/internal/guestexecjob"
	"github.com/shapehost/shapebox/internal/guestfile"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/transitiontest"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// cpDecoder is one of the bounded strict route decoders of node and
// project routes, with the destination types its callers decode into.
type cpDecoder struct {
	name   string
	decode func(http.ResponseWriter, *http.Request, any) bool
	limit  int64
	// typed: an over-bound body is refused 413 request_too_large with
	// limit_bytes (CKP-19), and a declared length over the bound is refused
	// before any byte is read.
	typed bool
	dst   []func() any
}

func dstOf[T any]() func() any { return func() any { return new(T) } }

// cpDecoders lists the route decoders other than the 16 KiB decode
// (FuzzNodeDecode) with the named body types of their call sites and the
// distinctive members of their anonymous bodies.
func cpDecoders() []cpDecoder {
	return []cpDecoder{
		{name: "decodeReboot", decode: decodeReboot, limit: rebootBodyLimit, typed: true, dst: []func() any{
			dstOf[hostruntime.RebootPreparation](),
			dstOf[struct {
				OperationID string                             `json:"operation_id"`
				Result      hostruntime.RebootCollectionResult `json:"result"`
			}](),
			dstOf[struct {
				OperationID string                             `json:"operation_id"`
				Result      hostruntime.RebootRetirementResult `json:"result"`
			}](),
			dstOf[struct {
				RegistrationID string                            `json:"registration_id"`
				SHA256         string                            `json:"registration_sha256"`
				Current        hostruntime.GenerationObservation `json:"current_generation"`
			}](),
		}},
		{name: "decodeRebootRegistration", decode: decodeRebootRegistration, limit: rebootRegistrationBodyLimit, typed: true, dst: []func() any{dstOf[machines.RebootRegistration]()}},
		{name: "decodeRebootCollection", decode: decodeRebootCollection, limit: rebootCollectionBodyLimit, typed: true, dst: []func() any{dstOf[struct {
			RegistrationID string `json:"registration_id"`
			Key            string `json:"key"`
			Acknowledged   bool   `json:"storage_loss_acknowledged"`
		}]()}},
		{name: "decodeTransition", decode: decodeTransition, limit: 1 << 20, dst: []func() any{
			dstOf[hostruntime.TransitionResumeExecution](),
			dstOf[hostruntime.OrdinaryResumeCleanupExecution](),
			dstOf[hostruntime.TransitionResumeResult](),
			dstOf[hostruntime.TransitionCollectResult](),
			dstOf[hostruntime.TransitionCleanupResult](),
			dstOf[hostruntime.OrdinaryResumeCleanupResult](),
			dstOf[struct {
				Key       string                                       `json:"key"`
				Expected  checkpoint.TransitionOwnership               `json:"expected_ownership"`
				Authority hostruntime.TransitionExecutionAuthorization `json:"authority"`
			}](),
			dstOf[struct {
				Key              string                                   `json:"key"`
				PolicyID         string                                   `json:"policy_id"`
				ArtifactPolicyID string                                   `json:"artifact_policy_id"`
				Evidence         hostruntime.CheckpointTransitionEvidence `json:"evidence"`
			}](),
			dstOf[struct {
				Key            string                                  `json:"key"`
				Kind           string                                  `json:"kind"`
				Expected       checkpoint.TransitionOwnership          `json:"expected_ownership"`
				Unacknowledged *hostruntime.TransitionLaunchedIdentity `json:"unacknowledged,omitempty"`
			}](),
		}},
		{name: "decodeCheckpointCleanup", decode: decodeCheckpointCleanup, limit: 256 << 10, dst: []func() any{
			dstOf[hostruntime.SuspendResult](),
			dstOf[hostruntime.CheckpointCollectResult](),
			dstOf[hostruntime.CheckpointColdRecoveryResult](),
			dstOf[hostruntime.CheckpointColdLaunchRecoveryResult](),
			dstOf[hostruntime.CheckpointColdDisposalResult](),
			dstOf[hostruntime.CheckpointColdContainedRecoveryResult](),
			dstOf[hostruntime.CheckpointCleanupResult](),
			dstOf[hostruntime.CheckpointAbortResult](),
		}},
		{name: "decodeExec", decode: decodeExec, limit: 64 << 10, dst: []func() any{
			dstOf[struct {
				Key     string            `json:"key"`
				Command guestexec.Command `json:"command"`
			}](),
			dstOf[struct {
				Result guestexec.Result `json:"result"`
			}](),
			dstOf[struct {
				Command guestexec.RetirementCommand  `json:"command"`
				Receipt *guestexec.RetirementReceipt `json:"receipt,omitempty"`
			}](),
			dstOf[struct {
				JobID       string                   `json:"job_id"`
				Observation guestexecjob.Observation `json:"observation"`
			}](),
		}},
		{name: "decodeFile", decode: decodeFile, limit: 64 << 10, dst: []func() any{
			dstOf[machines.PublicationResult](),
			dstOf[machines.PublicationQuota](),
			dstOf[machines.PublicationJournalRetirementRequest](),
			dstOf[machines.PublicationCollectionResult](),
			dstOf[machines.PublicationCollectionProgressReport](),
			dstOf[machines.PublicationCollectionPageRequest](),
			dstOf[machines.PublicationCancellationRefusalRequest](),
			dstOf[machines.PublicationCancellation](),
			dstOf[machines.IdlePolicy](),
			dstOf[machines.CheckpointResumeFailureReport](),
			dstOf[hostruntime.TransitionTerminalResult](),
			dstOf[hostruntime.TransitionTerminalExecution](),
			dstOf[hostruntime.TransitionPredecessorDisposalResult](),
			dstOf[hostruntime.TransitionOwnershipObservationResult](),
			dstOf[hostruntime.TransitionDisposalResult](),
			dstOf[hostruntime.TransitionAmbiguousResult](),
			dstOf[hostruntime.TransitionAmbiguousDisposalResult](),
			dstOf[hostruntime.SnapshotResult](),
			dstOf[hostruntime.ResumeResult](),
			dstOf[hostruntime.OrdinaryResumeRecoveryResult](),
			dstOf[hostruntime.OrdinaryResumeDisposalResult](),
			dstOf[hostruntime.ExportStatus](),
			dstOf[hostruntime.CheckpointResumeRetirementResult](),
			dstOf[hostruntime.CheckpointResumeRetirementRefusal](),
			dstOf[hostruntime.CheckpointResumeRefusalResult](),
			dstOf[hostruntime.CheckpointResumeDisposalResult](),
			dstOf[hostruntime.CheckpointRecoveryProbeResult](),
			dstOf[hostruntime.CheckpointDiscoveryResult](),
			dstOf[struct {
				Key     string            `json:"key"`
				Command guestfile.Command `json:"command"`
			}](),
			dstOf[struct {
				Result guestfile.Result `json:"result"`
			}](),
			dstOf[struct {
				Abort   hostruntime.PublicationImportAbort        `json:"abort"`
				Receipt hostruntime.PublicationImportAbortReceipt `json:"receipt"`
			}](),
			dstOf[struct {
				ExpectedOwnership checkpoint.Ownership `json:"expected_ownership"`
				CheckpointID      string               `json:"checkpoint_id"`
			}](),
		}},
	}
}

type cpEndless struct{}

func (cpEndless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = ' '
	}
	return len(p), nil
}

type cpCounter struct {
	r io.Reader
	n int64
}

func (c *cpCounter) Read(p []byte) (int, error) {
	n, e := c.r.Read(p)
	c.n += int64(n)
	return n, e
}

// Body modes: the exact body; the body followed by unbounded whitespace; the
// exact body under a declared length one byte over the bound.
const (
	cpExact = iota
	cpEndlessBody
	cpOverDeclared
	cpModes
)

type cpResult struct {
	ok     bool
	status int
	body   string
	read   int64
	alloc  uint64
}

func runCPDecoder(d cpDecoder, dst any, body []byte, mode int) cpResult {
	var src io.Reader = bytes.NewReader(body)
	if mode == cpEndlessBody {
		src = io.MultiReader(src, cpEndless{})
	}
	counter := &cpCounter{r: src}
	r := httptest.NewRequest(http.MethodPost, "/v1/nodes/fuzz", counter)
	switch mode {
	case cpExact:
		r.ContentLength = int64(len(body))
	case cpEndlessBody:
		r.ContentLength = -1
	case cpOverDeclared:
		r.ContentLength = d.limit + 1
	}
	w := httptest.NewRecorder()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	ok := d.decode(w, r, dst)
	runtime.ReadMemStats(&after)
	return cpResult{ok: ok, status: w.Code, body: w.Body.String(), read: counter.n, alloc: after.TotalAlloc - before.TotalAlloc}
}

func cpStrict(body []byte, dst any) bool {
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	return d.Decode(dst) == nil && d.Decode(new(any)) == io.EOF
}

func checkCPDecoder(t *testing.T, d cpDecoder, newDst func() any, body []byte, mode int) {
	t.Helper()
	dst := newDst()
	got := runCPDecoder(d, dst, body, mode)
	if got.read > d.limit+1 {
		t.Fatalf("%s read %d bytes, limit %d", d.name, got.read, d.limit)
	}
	if bound := uint64(8*d.limit + 4<<20); got.alloc > bound {
		t.Fatalf("%s allocated %d bytes for a %d-byte bound", d.name, got.alloc, d.limit)
	}
	tooLarge := `{"error":"request_too_large","limit_bytes":` + strconv.FormatInt(d.limit, 10) + "}\n"
	if got.ok {
		// Success writes nothing: the route answers.
		if got.status != 200 || got.body != "" {
			t.Fatalf("%s accepted and wrote %d %q", d.name, got.status, got.body)
		}
		if mode == cpEndlessBody || int64(len(body)) > d.limit || (d.typed && mode == cpOverDeclared) {
			t.Fatalf("%s accepted an over-bound body (mode %d, %d bytes)", d.name, mode, len(body))
		}
	} else {
		// Refusals are typed: 400 invalid_request, or for the reboot family
		// 413 request_too_large exactly when the bound was hit. An exact body
		// longer than the bound is also declared over it.
		declaredOver := mode == cpOverDeclared || (mode == cpExact && int64(len(body)) > d.limit)
		// A body that reaches the bound by streaming may also hold a syntax
		// error before it: the JSON decoder can read ahead to the bound
		// before reporting it (`,` followed by unbounded whitespace), and the
		// syntax error wins. Either typed refusal is then correct;
		// TestCPDecoderBounds pins 413 for a valid prefix.
		invalid := "{\"error\":\"invalid_request\"}\n"
		over := d.typed && (declaredOver || got.read > d.limit)
		streamed := over && !declaredOver && got.status == 400 && got.body == invalid
		switch {
		case over && !streamed && (got.status != 413 || got.body != tooLarge):
			t.Fatalf("%s refused an over-bound body with %d %q", d.name, got.status, got.body)
		case !over && (got.status != 400 || got.body != invalid):
			t.Fatalf("%s refused with %d %q", d.name, got.status, got.body)
		}
		if d.typed && declaredOver && got.read != 0 {
			t.Fatalf("%s read %d bytes of a body declared over its bound", d.name, got.read)
		}
		if mode == cpEndlessBody && !d.typed && got.status != 400 {
			t.Fatalf("%s answered %d to an unbounded body", d.name, got.status)
		}
		return
	}
	// The pure validators callers run next never panic on a decoded value.
	if v, ok := dst.(interface{ Valid() bool }); ok {
		_ = v.Valid()
	}
	// decode -> encode -> decode is stable.
	first, e := json.Marshal(dst)
	if e != nil {
		t.Fatalf("%s: accepted value does not encode: %v", d.name, e)
	}
	again := newDst()
	if !cpStrict(first, again) {
		t.Fatalf("%s: re-encoded value refused: %.300s", d.name, first)
	}
	if second, _ := json.Marshal(again); !bytes.Equal(first, second) {
		t.Fatalf("%s: encoding not stable:\n%.300s\n%.300s", d.name, first, second)
	}
	// Strictness: an unknown member and a trailing value are refused.
	trimmed := bytes.TrimRight(body, " \t\r\n")
	if len(trimmed) > 2 && trimmed[len(trimmed)-1] == '}' {
		extended := append(append([]byte{}, trimmed[:len(trimmed)-1]...), []byte(`,"fuzz_unknown_member":1}`)...)
		if runCPDecoder(d, newDst(), extended, cpExact).ok {
			t.Fatalf("%s: unknown member accepted", d.name)
		}
	}
	if runCPDecoder(d, newDst(), append(append([]byte{}, body...), []byte(" {}")...), cpExact).ok {
		t.Fatalf("%s: trailing value accepted", d.name)
	}
}

func cpSeeds(newDst func() any, limit int64) [][]byte {
	zero, _ := json.Marshal(newDst())
	seeds := [][]byte{zero}
	if v := newDst(); transitiontest.FillSeed(v) {
		if raw, e := json.Marshal(v); e == nil && int64(len(raw)) <= limit {
			seeds = append(seeds, raw)
		}
	}
	return seeds
}

// TestCPDecoderBounds pins each decoder's bound: an unbounded body is read to
// exactly one byte past it and refused, a declared length over a typed bound
// is refused 413 before any byte is read, and a body exactly at the bound
// (a valid value padded with whitespace) is accepted.
func TestCPDecoderBounds(t *testing.T) {
	for _, d := range cpDecoders() {
		got := runCPDecoder(d, d.dst[0](), nil, cpEndlessBody)
		want := 400
		if d.typed {
			want = 413
		}
		if got.read != d.limit+1 || got.ok || got.status != want {
			t.Errorf("%s: unbounded body read %d (limit %d), ok %v, status %d", d.name, got.read, d.limit, got.ok, got.status)
		}
		for _, newDst := range d.dst {
			seeds := cpSeeds(newDst, d.limit)
			for _, seed := range seeds {
				for mode := 0; mode < cpModes; mode++ {
					checkCPDecoder(t, d, newDst, seed, mode)
				}
				if !runCPDecoder(d, newDst(), seed, cpExact).ok {
					t.Errorf("%s: seed refused: %.200s", d.name, seed)
				}
			}
			at := append(append([]byte{}, seeds[0]...), bytes.Repeat([]byte(" "), int(d.limit)-len(seeds[0]))...)
			if !runCPDecoder(d, newDst(), at, cpExact).ok || runCPDecoder(d, newDst(), append(at, ' '), cpExact).ok {
				t.Errorf("%s: bound is not exactly %d bytes", d.name, d.limit)
			}
		}
	}
}

// FuzzCPRouteDecoders feeds node and project route bodies to the bounded
// strict decoders other than decode: decodeReboot (8 MiB),
// decodeRebootRegistration (16 MiB + 64 KiB, read only after the platform
// administrator check), decodeRebootCollection (16 KiB), decodeTransition
// (1 MiB), decodeCheckpointCleanup (256 KiB), decodeExec and decodeFile
// (64 KiB), each into the body types of its call sites. Properties: at most
// limit+1 bytes read and bounded allocation, also for an unbounded body;
// success writes nothing and only for a body within the bound; refusals are
// 400 invalid_request, or 413 request_too_large with limit_bytes exactly when
// a reboot bound is hit (before any read for a declared length over it); the
// type's Valid never panics; an accepted value re-encodes stably; an unknown
// member and a trailing value are refused.
func FuzzCPRouteDecoders(f *testing.F) {
	decoders := cpDecoders()
	for i, d := range decoders {
		for j, newDst := range d.dst {
			for _, seed := range cpSeeds(newDst, d.limit) {
				f.Add(uint8(i), uint8(j), seed, uint8(cpExact))
			}
		}
		f.Add(uint8(i), uint8(0), []byte(`{"key":"`+strings.Repeat("k", 32)+`"`), uint8(cpEndlessBody))
		f.Add(uint8(i), uint8(0), []byte(`{}`), uint8(cpOverDeclared))
	}
	f.Fuzz(func(t *testing.T, which, dst uint8, body []byte, mode uint8) {
		d := decoders[int(which)%len(decoders)]
		checkCPDecoder(t, d, d.dst[int(dst)%len(d.dst)], body, int(mode)%cpModes)
	})
}

// Exercise the real session dispatcher without provisioning review evidence.
func FuzzUpgradeAuthorizationRoute(f *testing.F) {
	for _, body := range []string{
		authzUpgradeAuthorize, authzEmpty, authzUpgradeAuthorize + "\n",
		strings.Replace(authzUpgradeAuthorize, `"ii"`, `"iii"`, 1),
		strings.Replace(authzUpgradeAuthorize, hex32a, strings.Repeat("b", 32), 1),
		strings.Replace(authzUpgradeAuthorize, `{`, `{"class":"ii",`, 1),
		strings.Replace(authzUpgradeAuthorize, `{`, `{"archive":"untrusted",`, 1),
	} {
		f.Add([]byte(body), false)
		f.Add([]byte(body), true)
	}
	f.Fuzz(func(t *testing.T, body []byte, endless bool) {
		_, valid := machines.ParseUpgradeAuthorization(hex32a, body)
		for _, admin := range []bool{false, true} {
			p := auth.Principal{User: auth.User{ID: hex32a, PlatformAdmin: admin}, SessionID: hex32a, ExpiresAt: time.Now().Add(time.Hour)}
			reader := &cpCounter{r: bytes.NewReader(body)}
			if endless {
				reader.r = io.MultiReader(reader.r, cpEndless{})
			}
			r := httptest.NewRequest(http.MethodPost, "/v1/nodes/"+hex32a+"/upgrade-authorize", reader)
			w := httptest.NewRecorder()
			if !new(Handler).upgradeAuthorizationRequest(w, r, p) {
				t.Fatal("authorization route skipped")
			}
			want := http.StatusBadRequest
			if !admin {
				want = http.StatusForbidden
			} else if valid && !endless {
				want = http.StatusNotFound
			}
			if w.Code != want || reader.n > (16<<10)+1 || !admin && reader.n != 0 {
				t.Fatalf("admin=%v: got %d after reading %d bytes, want %d", admin, w.Code, reader.n, want)
			}
		}
	})
}

// FuzzUpgradeHeartbeatRoute checks the actual dispatcher with no reviewer
// installed. Only a canonical body for this operation may reach that gate.
func FuzzUpgradeHeartbeatRoute(f *testing.F) {
	for _, body := range []string{authzHeartbeatRegistration, authzHeartbeatPoll, authzEmpty, authzHeartbeatPoll + "\n", strings.Replace(authzHeartbeatRegistration, hex32a, strings.Repeat("b", 32), 1)} {
		f.Add([]byte(body), false)
		f.Add([]byte(body), true)
	}
	f.Fuzz(func(t *testing.T, body []byte, endless bool) {
		reg, registrationOK := upgradegrant.ParseCoordinationRegistration(body)
		_, pollOK := upgradegrant.ParseCoordinationPoll(body)
		for action, valid := range map[string]bool{"register": registrationOK && reg.Node() == hex32a, "confirm": pollOK} {
			for _, admin := range []bool{false, true} {
				principal := auth.Principal{User: auth.User{ID: hex32a, PlatformAdmin: admin}, SessionID: hex32a, ExpiresAt: time.Now().Add(time.Hour)}
				reader := &cpCounter{r: bytes.NewReader(body)}
				if endless {
					reader.r = io.MultiReader(reader.r, cpEndless{})
				}
				r := httptest.NewRequest(http.MethodPost, "/v1/nodes/"+hex32a+"/upgrade-heartbeat/"+action, reader)
				w := httptest.NewRecorder()
				if !new(Handler).upgradeHeartbeatRequest(w, r, principal) {
					t.Fatal("coordination handler skipped", action)
				}
				want := http.StatusBadRequest
				if !admin {
					want = http.StatusForbidden
				} else if valid && !endless {
					want = http.StatusNotFound
				}
				if w.Code != want || reader.n > (16<<10)+1 || !admin && reader.n != 0 {
					t.Fatalf("%s admin=%v: got %d after reading %d bytes, want %d", action, admin, w.Code, reader.n, want)
				}
			}
		}
	})
}
