package httpapi

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/desktoprelay"
	"github.com/shapehost/shapebox/internal/filestreamrelay"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/previewrelay"
	"github.com/shapehost/shapebox/internal/transitiontest"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// authzClass describes who may reach a browser-facing route.
type authzClass int

const (
	// authzPublic routes are reachable without a session (login, bootstrap, OIDC).
	authzPublic authzClass = iota
	// authzSessionRoute routes need any valid session but no project membership.
	authzSessionRoute
	// authzProject routes are scoped to the {project} path segment.
	authzProject
	// authzAdmin routes need platform_admin and are not project scoped.
	authzAdmin
)

// authzRoute is one entry of the browser-facing authorization matrix.
//
// Path placeholders: {project} {machine} {id} {op} {user} {node} {policy}.
// Body is the JSON body sent on mutations; it is shaped so that an authorized
// owner would pass request validation, which makes a refusal attributable to
// authorization rather than to malformed input.
type authzRoute struct {
	Method string
	Path   string
	Class  authzClass
	Body   string
	// Socket is the WebSocket subprotocol for browser upgrade routes.
	Socket string
	// Stream marks the server-sent operation event stream.
	Stream bool
	// Resource names the fixture sub-resource whose real id fills {id}.
	Resource string
	// AdminMember routes require platform_admin AND write membership of
	// {project}; a project owner who is not a platform admin is refused.
	AdminMember bool
	// ProbeMayRefuse documents why the authorized probe may legitimately be
	// answered 403 (the fixture holds no such record and absence is 403).
	ProbeMayRefuse string
	// NoOwnerProbe skips the final authorized probe for routes whose success
	// would destroy the fixture session (logout, password change).
	NoOwnerProbe bool
	// Machine names the fixture resource whose machine id fills {machine}
	// instead of the running fixture machine, for routes whose authorized
	// answer needs that machine's records (SEC-19).
	Machine string
}

func (r authzRoute) mutation() bool { return r.Method == "POST" || r.Method == "DELETE" }
func (r authzRoute) name() string   { return r.Method + " " + r.Path }

// authzNoCheckpointRecord documents authorized probes that name checkpoint
// work the fixture's running machine never had: the missing record answers
// 403 unauthorized, exactly like an unknown id (finding F1).
const authzNoCheckpointRecord = "the fixture holds no such checkpoint record; absence is 403"

const (
	authzKey   = `{"key":"authz-matrix"}`
	authzEmpty = `{}`
	// authzReusedKey is an idempotency key every probed project already used
	// for every action in authzIdempotentActions, with another request.
	authzReusedKey = "authz-matrix-reused"
)

// authzIdempotentActions are the operation actions whose idempotency record a
// project route reads (internal/machines). TestAuthzIdempotentActionsComplete
// keeps the list equal to the sources.
var authzIdempotentActions = []string{
	"machine.checkpoint-transition",
	"machine.checkpoint-transition-ambiguous",
	"machine.checkpoint-transition-ambiguous-disposal",
	"machine.checkpoint-transition-cancel",
	"machine.checkpoint-transition-cleanup",
	"machine.checkpoint-transition-collect",
	"machine.checkpoint-transition-disposal",
	"machine.checkpoint-transition-predecessor-disposal",
	"machine.checkpoint-transition-terminal",
	"machine.checkpoint.abort",
	"machine.checkpoint.cancel",
	"machine.checkpoint.cold-dispose",
	"machine.checkpoint.cold-recover",
	"machine.checkpoint.cold-recover-contained",
	"machine.checkpoint.cold-recover-uncertain",
	"machine.checkpoint.collect",
	"machine.checkpoint.damage-fence",
	"machine.checkpoint.damage-recover",
	"machine.checkpoint.delete",
	"machine.checkpoint.ordinary-cleanup-repair",
	"machine.checkpoint.ordinary-disposal-repair",
	"machine.checkpoint.ordinary-resume-cleanup",
	"machine.checkpoint.ordinary-resume-dispose",
	"machine.checkpoint.ordinary-resume-recovery",
	"machine.checkpoint.ordinary-resume-recovery-repair",
	"machine.checkpoint.resume-dispose",
	"machine.checkpoint.resume-retire",
	"machine.checkpoint.suspend_abort",
	"machine.checkpoint.suspend-residue-dispose",
	"machine.create",
	"machine.delete",
	"machine.restore",
	"machine.restore.abort",
	"machine.restore.publication",
	"machine.resume",
	"machine.start",
	"machine.stop",
	"machine.suspend",
	"snapshot.create",
	"snapshot.delete",
	"snapshot.publication.collection.reassign",
	"snapshot.publication.delete",
	"snapshot.publication.delete.revoke",
	"snapshot.publish",
	"snapshot.publish.cancel",
}

// Every idempotent action named in internal/machines is seeded under
// authzReusedKey, so no route's key-reuse probe is silently a fresh-key probe.
func TestAuthzIdempotentActionsComplete(t *testing.T) {
	files, err := filepath.Glob("../machines/*.go")
	if err != nil {
		t.Fatal(err)
	}
	literal := regexp.MustCompile(`action='([a-z0-9._-]+)' AND idempotency_key`)
	helper := regexp.MustCompile(`(?:publication|snapshot)Request\(ctx, tx, project, "([a-z0-9._-]+)"`)
	found := map[string]bool{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, re := range []*regexp.Regexp{literal, helper} {
			for _, m := range re.FindAllSubmatch(src, -1) {
				found[string(m[1])] = true
			}
		}
	}
	var want []string
	for action := range found {
		want = append(want, action)
	}
	sort.Strings(want)
	got := append([]string(nil), authzIdempotentActions...)
	sort.Strings(got)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("authzIdempotentActions = %v, sources name %v", got, want)
	}
}

// Structurally valid bodies of the four routes whose input validation runs
// before authorization (findings register SEC-19). Built from the
// transitiontest fixtures so that every actor's answer is the route's
// authorization decision rather than an input refusal; none was observed on
// a host. {policy} and {checkpoint} are filled by the integration fixture.
var authzTransitionPolicyBody, authzTransitionPrepareBody = authzTransitionPreparationBodies()
var authzTransitionAmbiguousBody = authzJSON(authzTransitionAmbiguousInput())
var authzOrdinaryRecoverBody = authzJSON(authzOrdinaryRecoverInput())

// authzSEC19Routes are the routes whose matrix bodies replaced an input
// refusal (SEC-19), with the exact answer their authorized actor gets:
// approval succeeds; the prepare, ambiguous and ordinary-recovery
// admissions reach the state checks behind authorization (the fixture node
// holds no target qualification capacity for the preparation, the checkpoint
// is not transitioning, the fixture holds no such resume) and are refused
// with a state answer, never the unknown answer.
var authzSEC19Routes = map[string]string{
	"POST /v1/checkpoint-transition-policies":                    "200",
	"POST " + authzMachine("checkpoint-transition-prepare"):      `409 {"error":"no_capacity"}`,
	"POST " + authzMachine("checkpoint-transition-ambiguous"):    `409 {"error":"conflict"}`,
	"POST " + authzMachine("checkpoint-ordinary-resume-recover"): `409 {"error":"conflict"}`,
}

func authzJSON(v any) string {
	raw, e := json.Marshal(v)
	if e != nil {
		panic(e)
	}
	return string(raw)
}

const authzTeardownPath = "/v1/admin/teardown-approval"

var authzTeardownBody = authzJSON(struct {
	StatementSHA256 string `json:"statement_sha256"`
	Signature       []byte `json:"signature"`
}{hex64a, make([]byte, 64)})

// The coordination protocol requires a 32-digit hexadecimal node ID.
// These synthetic pins exercise decoding without installing issuer evidence.
const authzHeartbeatPath = "/v1/nodes/{node}/upgrade-heartbeat/"
const authzUpgradeAuthorizePath = "/v1/nodes/{node}/upgrade-authorize"

var authzUpgradeAuthorize = authzJSON(machines.UpgradeAuthorizationRequest{
	Key: "authz-upgrade", Class: "ii", UpgradeAuthorizationInput: machines.UpgradeAuthorizationInput{
		NodeID: hex32a, InstallSHA256: hex64a, GenerationSHA256: hex64a,
		ManifestSHA256: hex64a, PolicyID: hex32a, ValiditySeconds: 600,
	},
})

var authzHeartbeatRegistration = authzJSON(upgradegrant.CoordinationRegistration{
	Forward: &upgradegrant.HeartbeatRegistration{
		HeartbeatAttempt: upgradegrant.HeartbeatAttempt{
			Node: hex32a, Certificate: [32]byte{1}, Expires: time.Unix(2000000000, 0).UTC(),
			Sequence: 1, Generation: hex64a,
			Pending: upgradegrant.Pending{Authorization: hex64a, Plan: hex64a},
		},
		Intent: time.Unix(1800000000, 0).UTC(), SourceGeneration: strings.Repeat("b", 64),
		TargetManifest: hex64a, TargetHelper: hex64a,
	},
})
var authzHeartbeatPoll = authzJSON(upgradegrant.CoordinationPoll{ID: hex32a})

func authzTransitionPreparationBodies() (string, string) {
	p, e := transitiontest.Preparation(time.Now())
	policy := authzJSON(struct {
		Key    string                                 `json:"key"`
		Pool   string                                 `json:"pool"`
		Policy hostruntime.CheckpointTransitionPolicy `json:"policy"`
	}{"authz-matrix", "lab", p})
	prepare := authzJSON(struct {
		Key              string                                   `json:"key"`
		PolicyID         string                                   `json:"policy_id"`
		ArtifactPolicyID string                                   `json:"artifact_policy_id"`
		Evidence         hostruntime.CheckpointTransitionEvidence `json:"evidence"`
	}{"authz-matrix", p.PolicyID, "{policy}", e})
	return policy, prepare
}

type authzAmbiguousInput struct {
	Key       string                                       `json:"key"`
	Expected  checkpoint.TransitionOwnership               `json:"expected_ownership"`
	Authority hostruntime.TransitionExecutionAuthorization `json:"authority"`
	Prepared  hostruntime.PersistentOwnership              `json:"prepared"`
}

// The fixture ambiguous retirement, naming the fixture checkpoint so the
// authorized actor's admission reaches the checkpoint's state.
func authzTransitionAmbiguousInput() authzAmbiguousInput {
	x, _, _ := transitiontest.Ambiguous()
	expected := x.Command.ExpectedOwnership
	expected.CheckpointID = "{checkpoint}"
	return authzAmbiguousInput{"authz-matrix", expected, hostruntime.TransitionExecutionAuthorization{Version: 1, Execution: x.Command.Execution}, x.Command.Prepared}
}

type authzOrdinaryInput struct {
	Key string `json:"key"`
	machines.OrdinaryResumeRecoveryAdmission
}

func authzOrdinaryRecoverInput() authzOrdinaryInput {
	r := transitiontest.OrdinaryResume()
	r.MachineCommandSHA256 = strings.Repeat("9", 64) // bound, as the CP issues it
	c, _, _ := transitiontest.OrdinaryRecovery(r)
	return authzOrdinaryInput{"authz-matrix", machines.OrdinaryResumeRecoveryAdmission{ResumeOperationID: r.Identity.OperationID, ResumeCommandSHA256: r.SHA256(), ExpectedOwnership: c.ExpectedOwnership, Prepared: c.Prepared, Launched: c.Launched, HistoricalHelperSHA256: c.HistoricalHelperSHA256, HistoricalProvenanceSHA256: c.HistoricalProvenanceSHA256, RecoveryHelperSHA256: c.RecoveryHelperSHA256}}
}

// TestAuthzSEC19BodiesPassInputValidation re-runs, natively, the structural
// checks each SEC-19 route applies before authorization, so a matrix
// refusal of these bodies is an authorization answer (SEC-19).
func TestAuthzSEC19BodiesPassInputValidation(t *testing.T) {
	var policy struct {
		Key    string                                 `json:"key"`
		Pool   string                                 `json:"pool"`
		Policy hostruntime.CheckpointTransitionPolicy `json:"policy"`
	}
	if e := json.Unmarshal([]byte(authzTransitionPolicyBody), &policy); e != nil || !policy.Policy.ValidAt(time.Now()) || len(authzTransitionPolicyBody) > 16384 {
		t.Fatal("policy body", e, len(authzTransitionPolicyBody))
	}
	var prepare struct {
		PolicyID string                                   `json:"policy_id"`
		Evidence hostruntime.CheckpointTransitionEvidence `json:"evidence"`
	}
	if e := json.Unmarshal([]byte(authzTransitionPrepareBody), &prepare); e != nil || !prepare.Evidence.Valid() || prepare.PolicyID != policy.Policy.PolicyID || hostruntime.ValidateCheckpointTransitionDiff(policy.Policy, prepare.Evidence) != nil || len(authzTransitionPrepareBody) > 1<<20 {
		t.Fatal("prepare body", e)
	}
	a := authzTransitionAmbiguousInput()
	if a.Prepared.Validate() != nil || !hexDigest(a.Authority.Execution.SHA256()) || len(authzTransitionAmbiguousBody) > 1<<20 {
		t.Fatal("ambiguous body")
	}
	o := authzOrdinaryRecoverInput()
	if o.Prepared.Validate() != nil || o.Launched.Validate(o.Prepared) != nil || !hexDigest(o.ResumeCommandSHA256) || len(authzOrdinaryRecoverBody) > 65536 {
		t.Fatal("ordinary recovery body", len(authzOrdinaryRecoverBody))
	}
	seen := 0
	for _, r := range authzRoutes {
		want, ok := authzSEC19Routes[r.name()]
		if !ok {
			continue
		}
		seen++
		if want == "" || r.ProbeMayRefuse != "" || (r.Class == authzProject) != r.AdminMember {
			t.Errorf("%s: SEC-19 row must be admin-only with an exact authorized answer", r.name())
		}
	}
	if seen != len(authzSEC19Routes) {
		t.Fatalf("authzSEC19Routes names %d matrix routes, want %d", seen, len(authzSEC19Routes))
	}
}

func hexDigest(s string) bool { return regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(s) }

// authzMachine prefixes a project machine sub-route.
func authzMachine(suffix string) string { return "/v1/projects/{project}/machines/{machine}/" + suffix }

// authzRoutes is the exhaustive list of browser/user routes served by
// Handler.ServeHTTP. TestAuthzMatrixCoversEveryDispatcherRoute fails when the
// dispatcher gains a /v1/ literal or path segment that is not represented here.
var authzRoutes = []authzRoute{
	// Session establishment and federation (server.go, oidc.go).
	{Method: "POST", Path: "/v1/login", Class: authzPublic, Body: `{"email":"nobody@example.test","password":"not the password at all"}`},
	{Method: "POST", Path: "/v1/bootstrap", Class: authzPublic, Body: `{"token":"invalid","email":"nobody@example.test","password":"not the password at all","project":"P"}`},
	{Method: "GET", Path: "/v1/oidc/config", Class: authzPublic},
	{Method: "POST", Path: "/v1/oidc/start", Class: authzPublic, Body: authzEmpty},
	{Method: "GET", Path: "/v1/oidc/callback", Class: authzPublic},
	// Session-scoped (server.go).
	{Method: "GET", Path: "/v1/session", Class: authzSessionRoute},
	{Method: "GET", Path: "/v1/projects", Class: authzSessionRoute},
	{Method: "POST", Path: "/v1/account/password", Class: authzSessionRoute, Body: `{"current_password":"long matrix password","new_password":"another long matrix password"}`, NoOwnerProbe: true},
	{Method: "POST", Path: "/v1/logout", Class: authzSessionRoute, Body: authzEmpty, NoOwnerProbe: true},
	// Operations (server.go, operation_events.go).
	{Method: "GET", Path: "/v1/projects/{project}/operations/{op}", Class: authzProject},
	{Method: "GET", Path: "/v1/projects/{project}/operations/{op}/events", Class: authzProject, Stream: true},
	// Platform administration (provisioning.go).
	{Method: "POST", Path: authzTeardownPath, Class: authzAdmin, Body: authzTeardownBody},
	{Method: "GET", Path: "/v1/admin/users", Class: authzAdmin},
	{Method: "POST", Path: "/v1/admin/users", Class: authzAdmin, Body: `{"key":"11111111111111111111111111111111","spec":{"email":"matrix-created@example.test"},"password":"long matrix created password"}`},
	{Method: "POST", Path: "/v1/admin/users/{user}/disable", Class: authzAdmin, Body: `{"key":"77777777777777777777777777777777","spec":{}}`},
	{Method: "GET", Path: "/v1/admin/projects", Class: authzAdmin},
	{Method: "POST", Path: "/v1/admin/projects", Class: authzAdmin, Body: `{"key":"22222222222222222222222222222222","spec":{"name":"Matrix","owner_id":"{user}"}}`},
	{Method: "GET", Path: "/v1/admin/projects/{project}/members", Class: authzAdmin},
	{Method: "POST", Path: "/v1/admin/projects/{project}/members/{user}", Class: authzAdmin, Body: `{"key":"33333333333333333333333333333333","spec":{"role":"viewer"}}`},
	{Method: "POST", Path: "/v1/admin/projects/{project}/members/{user}/remove", Class: authzAdmin, Body: `{"key":"44444444444444444444444444444444","spec":{}}`},
	{Method: "POST", Path: "/v1/admin/projects/{project}/members/{user}/receipt", Class: authzAdmin, Body: `{"key":"44444444444444444444444444444444","action":"member.remove","spec":{}}`},
	// Platform administration (checkpoint_transition.go, publications.go, machines.go, artifact_policies.go, nodes.go).
	{Method: "POST", Path: "/v1/checkpoint-transition-policies", Class: authzAdmin, Body: authzTransitionPolicyBody},
	{Method: "POST", Path: "/v1/checkpoint-transition-policies/{policy}/revoke", Class: authzAdmin, Body: authzEmpty},
	{Method: "POST", Path: "/v1/publication-quotas/{project}", Class: authzAdmin, Body: `{"remote_mib":1,"pending_limit":1}`},
	{Method: "POST", Path: "/v1/node-capacities/{node}", Class: authzAdmin, Body: `{"vcpus":8,"memory_mib":4096,"disk_mib":8192}`},
	{Method: "POST", Path: "/v1/project-quotas/{project}", Class: authzAdmin, Body: `{"pool":"lab","machines":4,"vcpus":10,"memory_mib":10000,"disk_mib":10000}`},
	{Method: "POST", Path: "/v1/machine-templates", Class: authzAdmin, Body: `{"key":"authz-matrix-template","spec":{"name":"matrix","pool":"lab","artifact_policy_id":"{policy}","vcpus":1,"memory_mib":256,"overhead_mib":512,"disk_mib":256,"snapshot_mib":512}}`},
	{Method: "GET", Path: "/v1/node-artifact-policies", Class: authzAdmin},
	{Method: "POST", Path: "/v1/node-artifact-policies", Class: authzAdmin, Body: `{"pool":"lab","key":"55555555555555555555555555555555","artifacts":{"architecture":"amd64","helper":"` + hex64a + `","firecracker":"` + hex64a + `","jailer":"` + hex64a + `","kernel":"` + hex64a + `","rootfs":"` + hex64a + `","data_disk":"` + hex64a + `"}}`},
	{Method: "POST", Path: "/v1/node-artifact-policies/{policy}/revoke", Class: authzAdmin, Body: authzEmpty},
	{Method: "POST", Path: "/v1/node-enrollments", Class: authzAdmin, Body: `{"pool":"lab","key":"authz-matrix-enrollment","ttl_seconds":600}`},
	{Method: "POST", Path: "/v1/node-enrollments/{id}/cancel", Class: authzAdmin, Body: `{"reason":"withdrawn"}`, Resource: "ticket"},
	{Method: "GET", Path: "/v1/nodes", Class: authzAdmin},
	// Reboot retirement (reboot_retirement.go).
	// CKP-10 S1: the operator read of a machine's recorded damage diagnoses.
	{Method: "GET", Path: "/v1/recovery/checkpoint-damage/{machine}", Class: authzAdmin},
	{Method: "POST", Path: "/v1/recovery/roots", Class: authzAdmin, Body: authzEmpty}, // non-admins are refused before the body is read (CKP-19)
	{Method: "POST", Path: "/v1/recovery/collections/repair", Class: authzAdmin, Body: `{"operation_id":"` + hex32a + `","generation":1}`, ProbeMayRefuse: "the fixture holds no reboot collection; an unknown operation is 400"},
	{Method: "POST", Path: "/v1/nodes/{node}/certificate-recovery", Class: authzAdmin, Body: `{"key":"66666666666666666666666666666666","prior_fingerprint":"{fingerprint}","csr_sha256":"` + hex64a + `","ttl_seconds":300}`},
	// INS-08: an unknown, malformed or other node's ticket answers the same
	// 403 (TestCertificateRecoveryCancelRouteAnswersUnknownAndForeignAlike).
	{Method: "POST", Path: "/v1/nodes/{node}/certificate-recoveries/{id}/cancel", Class: authzAdmin, Body: `{"reason":"withdrawn"}`, Resource: "recovery"},
	// Probed after certificate recovery: revocation retires the fixture node.
	{Method: "POST", Path: "/v1/nodes/{node}/revoke", Class: authzAdmin, Body: authzEmpty},
	{Method: "GET", Path: "/v1/nodes/{node}/maintenance-plan", Class: authzAdmin},
	// Node CA rotation (node_ca_rotation.go, OPS-05 K2b). The fixture loads
	// no verify-only CA and no retirable CA, so stage and retire refuse with
	// a typed 409 after the administrator check; cutover always refuses.
	{Method: "GET", Path: "/v1/node-ca-rotation", Class: authzAdmin},
	{Method: "POST", Path: "/v1/node-ca-rotation/stage", Class: authzAdmin, Body: `{"verify_ca_sha256":"` + hex64a + `"}`},
	{Method: "POST", Path: "/v1/node-ca-rotation/retire", Class: authzAdmin, Body: `{"ca_pem":""}`},
	{Method: "POST", Path: "/v1/node-ca-rotation/cutover", Class: authzAdmin, Body: authzEmpty},
	{Method: "POST", Path: authzUpgradeAuthorizePath, Class: authzAdmin, Body: authzUpgradeAuthorize},
	{Method: "POST", Path: authzHeartbeatPath + "register", Class: authzAdmin, Body: authzHeartbeatRegistration},
	{Method: "POST", Path: authzHeartbeatPath + "confirm", Class: authzAdmin, Body: authzHeartbeatPoll},
	{Method: "POST", Path: "/v1/nodes/{node}/maintenance-mode", Class: authzAdmin, Body: `{"from":"active","to":"draining"}`},
	// Publication credential holders (publication_holders.go, SNP-06/SNP-13
	// S1). The fixture configures no publication destination and holds no
	// holder, so grant and revoke refuse with a typed 409 after the
	// administrator check.
	{Method: "GET", Path: "/v1/publication-credential-holders", Class: authzAdmin},
	{Method: "POST", Path: "/v1/publication-credential-holders", Class: authzAdmin, Body: `{"node_id":"{node}","role":"collector"}`},
	{Method: "POST", Path: "/v1/publication-credential-holders/revoke", Class: authzAdmin, Body: `{"holder_id":"` + hex32a + `"}`},
	{Method: "POST", Path: "/v1/publication-credential-holders/rotated", Class: authzAdmin, Body: `{"holder_id":"` + hex32a + `"}`},
	// Machine admission (machines.go).
	{Method: "GET", Path: "/v1/projects/{project}/machine-templates", Class: authzProject},
	{Method: "GET", Path: "/v1/projects/{project}/machines", Class: authzProject},
	{Method: "POST", Path: "/v1/projects/{project}/machines", Class: authzProject, Body: `{"key":"authz-matrix","template_id":"{template}"}`},
	{Method: "POST", Path: authzMachine("start"), Class: authzProject, Body: authzKey},
	{Method: "POST", Path: authzMachine("stop"), Class: authzProject, Body: authzKey},
	{Method: "POST", Path: authzMachine("delete"), Class: authzProject, Body: authzKey},
	// Checkpoint transition evidence and recovery (checkpoint_transition*.go).
	{Method: "POST", Path: authzMachine("checkpoint-transition-prepare"), Class: authzProject, AdminMember: true, Body: authzTransitionPrepareBody},
	{Method: "POST", Path: authzMachine("checkpoint-transition-resume"), Class: authzProject, Body: `{"key":"authz-matrix","preparation_id":"` + hex32a + `"}`},
	{Method: "POST", Path: authzMachine("checkpoint-transition-cleanup"), Class: authzProject, AdminMember: true, Body: authzKey},
	{Method: "POST", Path: authzMachine("checkpoint-transition-ambiguous"), Class: authzProject, AdminMember: true, Body: authzTransitionAmbiguousBody, Machine: "checkpoint-machine"},
	{Method: "POST", Path: authzMachine("checkpoint-transition-cancel"), Class: authzProject, AdminMember: true, Body: `{"key":"authz-matrix","checkpoint_id":"` + hex32a + `","command_sha256":"` + strings.Repeat("a", 64) + `","acknowledge_closed_unrun":true}`, ProbeMayRefuse: authzNoCheckpointRecord},
	{Method: "POST", Path: authzMachine("checkpoint-transition-terminal"), Class: authzProject, AdminMember: true, Body: `{"key":"authz-matrix","kind":"dead_exit"}`, ProbeMayRefuse: authzNoCheckpointRecord},
	{Method: "POST", Path: authzMachine("checkpoint-transition-repair"), Class: authzProject, AdminMember: true, Body: authzKey, ProbeMayRefuse: authzNoCheckpointRecord},
	{Method: "POST", Path: authzMachine("checkpoint-transition-no-delivery"), Class: authzProject, AdminMember: true, Body: authzKey, ProbeMayRefuse: authzNoCheckpointRecord},
	{Method: "POST", Path: authzMachine("checkpoint-transition-disposal"), Class: authzProject, AdminMember: true, Body: `{"key":"authz-matrix","terminal_operation_id":"` + hex32a + `"}`, ProbeMayRefuse: authzNoCheckpointRecord},
	{Method: "POST", Path: authzMachine("checkpoint-transition-ambiguous-disposal"), Class: authzProject, AdminMember: true, Body: `{"key":"authz-matrix","terminal_operation_id":"` + hex32a + `"}`, ProbeMayRefuse: authzNoCheckpointRecord},
	{Method: "POST", Path: authzMachine("checkpoint-transition-predecessor-disposal"), Class: authzProject, AdminMember: true, Body: `{"key":"authz-matrix","terminal_operation_id":"` + hex32a + `"}`, ProbeMayRefuse: authzNoCheckpointRecord},
	{Method: "POST", Path: "/v1/projects/{project}/checkpoints/{id}/transition-collect", Class: authzProject, AdminMember: true, Body: authzKey, Resource: "checkpoint"},
	{Method: "POST", Path: "/v1/projects/{project}/checkpoints/{id}/transition-ownership-observation", Class: authzProject, AdminMember: true, Body: authzEmpty, Resource: "checkpoint"},
	// Checkpoint lifecycle (checkpoints.go, checkpoint_*.go).
	{Method: "POST", Path: authzMachine("suspend"), Class: authzProject, Body: authzKey},
	{Method: "POST", Path: authzMachine("resume"), Class: authzProject, Body: authzKey},
	{Method: "POST", Path: authzMachine("checkpoint-delete"), Class: authzProject, Body: authzKey},
	{Method: "POST", Path: authzMachine("checkpoint-abort"), Class: authzProject, Body: authzKey},
	{Method: "POST", Path: authzMachine("checkpoint-suspend-abort"), Class: authzProject, Body: authzKey},
	// CKP-10 S2: a project writer fences a held damaged resume.
	{Method: "POST", Path: authzMachine("checkpoint-damage-fence"), Class: authzProject, Body: authzKey},
	{Method: "GET", Path: authzMachine("checkpoint-cold-recover"), Class: authzProject, ProbeMayRefuse: "an absent cold recovery answers 403 by design"},
	{Method: "POST", Path: authzMachine("checkpoint-cold-recover"), Class: authzProject, Body: `{"key":"authz-matrix","acknowledge_process_loss":true}`},
	{Method: "POST", Path: authzMachine("checkpoint-cold-dispose"), Class: authzProject, Body: authzKey},
	{Method: "POST", Path: authzMachine("checkpoint-cold-recover-uncertain"), Class: authzProject, Body: `{"key":"authz-matrix","acknowledge_target_data_loss":true}`},
	{Method: "POST", Path: authzMachine("checkpoint-cold-recover-contained"), Class: authzProject, Body: `{"key":"authz-matrix","acknowledge_termination":true,"acknowledge_target_data_loss":true}`},
	{Method: "POST", Path: authzMachine("checkpoint-resume-dispose"), Class: authzProject, AdminMember: true, Body: `{"key":"authz-matrix","retirement_operation_id":"` + hex32a + `"}`, ProbeMayRefuse: authzNoCheckpointRecord},
	{Method: "GET", Path: authzMachine("checkpoint-resume-disposals/{id}"), Class: authzProject, AdminMember: true, ProbeMayRefuse: authzGhostIDRoutes["GET "+authzMachine("checkpoint-resume-disposals/{id}")]},
	// CKP-105 follow-up S5b: the platform operator's R4 residue disposal.
	// The fixture machine holds no R4 checkpoint: the authorized probe
	// reaches the state check (409).
	{Method: "POST", Path: authzMachine("checkpoint-suspend-residue-dispose"), Class: authzProject, AdminMember: true, Body: authzKey},
	{Method: "GET", Path: authzMachine("checkpoint-suspend-residue-dispose"), Class: authzProject, AdminMember: true},
	{Method: "POST", Path: authzMachine("checkpoint-resume-retire"), Class: authzProject, AdminMember: true, Body: `{"key":"authz-matrix","historical_helper_sha256":"` + hex64a + `","historical_provenance_sha256":"` + hex64a + `"}`, ProbeMayRefuse: authzNoCheckpointRecord},
	{Method: "POST", Path: authzMachine("checkpoint-ordinary-resume-recover"), Class: authzProject, AdminMember: true, Body: authzOrdinaryRecoverBody},
	{Method: "POST", Path: authzMachine("checkpoint-ordinary-resume-recovery-repair"), Class: authzProject, AdminMember: true, Body: `{"key":"authz-matrix","recovery_operation_id":"` + hex32a + `","recovery_command_sha256":"` + hex64a + `","prior_execution_sha256":"` + hex64a + `"}`, ProbeMayRefuse: authzNoCheckpointRecord},
	{Method: "POST", Path: authzMachine("checkpoint-ordinary-resume-cleanup"), Class: authzProject, AdminMember: true, Body: `{"key":"authz-matrix","disposal_operation_id":"` + hex32a + `","helper_sha256":"` + hex64a + `"}`, ProbeMayRefuse: authzNoCheckpointRecord},
	{Method: "POST", Path: authzMachine("checkpoint-ordinary-resume-cleanup-repair"), Class: authzProject, AdminMember: true, Body: `{"key":"authz-matrix","cleanup_operation_id":"` + hex32a + `","prior_execution_sha256":"` + hex64a + `"}`, ProbeMayRefuse: authzNoCheckpointRecord},
	{Method: "POST", Path: authzMachine("checkpoint-ordinary-resume-dispose"), Class: authzProject, AdminMember: true, Body: `{"key":"authz-matrix","recovery_operation_id":"` + hex32a + `","helper_sha256":"` + hex64a + `"}`, ProbeMayRefuse: authzNoCheckpointRecord},
	{Method: "POST", Path: authzMachine("checkpoint-ordinary-resume-disposal-repair"), Class: authzProject, AdminMember: true, Body: `{"key":"authz-matrix","disposal_operation_id":"` + hex32a + `","prior_execution_sha256":"` + hex64a + `"}`, ProbeMayRefuse: authzNoCheckpointRecord},
	{Method: "GET", Path: "/v1/projects/{project}/checkpoints/{id}", Class: authzProject, Resource: "checkpoint"},
	{Method: "POST", Path: "/v1/projects/{project}/checkpoints/{id}/collect", Class: authzProject, Body: authzKey, Resource: "checkpoint"},
	{Method: "POST", Path: "/v1/projects/{project}/checkpoints/{id}/cancel", Class: authzProject, Body: authzKey, Resource: "checkpoint"},
	{Method: "POST", Path: "/v1/projects/{project}/checkpoints/{id}/discovery-refresh", Class: authzProject, Body: `{"discovery_sha256":"` + hex64a + `"}`, Resource: "checkpoint"},
	// Snapshots, publications and recovery (snapshots.go, publications.go, snapshot_recovery.go).
	{Method: "POST", Path: authzMachine("snapshots"), Class: authzProject, Body: authzKey},
	{Method: "GET", Path: "/v1/projects/{project}/snapshots", Class: authzProject},
	{Method: "GET", Path: "/v1/projects/{project}/snapshots/{id}", Class: authzProject, Resource: "snapshot"},
	{Method: "POST", Path: "/v1/projects/{project}/snapshots/{id}/delete", Class: authzProject, Body: authzKey, Resource: "snapshot"},
	{Method: "POST", Path: "/v1/projects/{project}/snapshots/{id}/restore", Class: authzProject, Body: authzKey, Resource: "snapshot"},
	{Method: "POST", Path: "/v1/projects/{project}/snapshots/{id}/publications", Class: authzProject, Body: authzKey, Resource: "snapshot"},
	{Method: "GET", Path: "/v1/projects/{project}/publications", Class: authzProject},
	{Method: "GET", Path: "/v1/projects/{project}/publications/{id}", Class: authzProject, Resource: "publication"},
	{Method: "POST", Path: "/v1/projects/{project}/publications/{id}/restore", Class: authzProject, Body: authzKey, Resource: "publication"},
	{Method: "POST", Path: "/v1/projects/{project}/publications/{id}/cancel", Class: authzProject, Body: authzKey, Resource: "publication"},
	{Method: "GET", Path: "/v1/projects/{project}/publications/{id}/retention", Class: authzProject, Resource: "publication"},
	{Method: "POST", Path: "/v1/projects/{project}/publications/{id}/delete", Class: authzProject, Body: authzKey, Resource: "publication"},
	{Method: "POST", Path: "/v1/projects/{project}/publications/{id}/delete-revoke", Class: authzProject, Body: authzKey, Resource: "publication"},
	{Method: "POST", Path: "/v1/projects/{project}/publications/{id}/collection-reassign", Class: authzProject, AdminMember: true, Body: `{"key":"authz-matrix","to_node_id":"node-matrix","disposition":"source_declared_lost"}`, Resource: "publication"},
	{Method: "POST", Path: authzMachine("publication-restore-abort"), Class: authzProject, Body: authzKey},
	{Method: "GET", Path: "/v1/projects/{project}/snapshot-recovery", Class: authzProject},
	// Idle policy, activity, wake and keepalive (idle.go).
	{Method: "GET", Path: authzMachine("idle-policy"), Class: authzProject},
	{Method: "POST", Path: authzMachine("idle-policy"), Class: authzProject, Body: `{"version":1,"idle_seconds":600,"max_runtime_seconds":0}`},
	{Method: "POST", Path: authzMachine("activity"), Class: authzProject, Body: `{"reporter":"authz-matrix","generation":1,"sequence":1}`},
	{Method: "POST", Path: authzMachine("wake"), Class: authzProject, Body: authzEmpty},
	{Method: "POST", Path: authzMachine("keepalive-leases"), Class: authzProject, Body: `{"key":"authz-matrix","ttl_seconds":60}`},
	{Method: "POST", Path: authzMachine("keepalive-leases/{id}/renew"), Class: authzProject, Body: `{"ttl_seconds":60}`, Resource: "lease"},
	{Method: "POST", Path: authzMachine("keepalive-leases/{id}/release"), Class: authzProject, Body: authzEmpty, Resource: "lease"},
	// Bounded guest operations (guest_exec.go, guest_file.go, android.go).
	{Method: "POST", Path: authzMachine("exec"), Class: authzProject, Body: `{"key":"authz-matrix","argv":["/bin/true"],"env":[],"cwd":"/","timeout_ms":1000,"max_output_bytes":1024}`},
	{Method: "GET", Path: authzMachine("exec/{id}"), Class: authzProject, Resource: "exec"},
	// Long-running guest exec jobs (guest_exec_job.go).
	{Method: "POST", Path: authzMachine("exec-jobs"), Class: authzProject, Body: `{"key":"authz-matrix","argv":["/bin/true"],"env":[],"cwd":"/","max_runtime_ms":1000,"tail_bytes":16}`},
	{Method: "GET", Path: authzMachine("exec-jobs/{id}"), Class: authzProject, Resource: "exec-job"},
	{Method: "POST", Path: authzMachine("exec-jobs/{id}/cancel"), Class: authzProject, Body: authzEmpty, Resource: "exec-job"},
	{Method: "POST", Path: authzMachine("files"), Class: authzProject, Body: `{"key":"authz-matrix","action":"get","name":"matrix.txt","size":0,"timeout_ms":1000}`},
	{Method: "GET", Path: authzMachine("files/{id}"), Class: authzProject, Resource: "file"},
	{Method: "POST", Path: authzMachine("android/actions"), Class: authzProject, Body: `{"key":"authz-matrix","action":"describe"}`},
	{Method: "GET", Path: authzMachine("android/actions/{id}"), Class: authzProject, Resource: "android"},
	// Private preview (preview.go).
	{Method: "POST", Path: authzMachine("previews"), Class: authzProject, Body: `{"key":"authz-matrix","port":8080}`},
	{Method: "GET", Path: authzMachine("previews/{id}"), Class: authzProject, Resource: "preview"},
	{Method: "POST", Path: authzMachine("previews/{id}/revoke"), Class: authzProject, Body: authzEmpty, Resource: "preview"},
	{Method: "POST", Path: authzMachine("previews/{id}/bootstrap-tickets"), Class: authzProject, Body: authzEmpty, Resource: "preview"},
	// Streamed file transfer (file_stream.go).
	{Method: "POST", Path: authzMachine("file-transfers"), Class: authzProject, Body: `{"key":"authz-matrix","action":"get","name":"matrix.bin","size":0,"max_bytes":1024}`},
	{Method: "GET", Path: authzMachine("file-transfers/{id}"), Class: authzProject, Resource: "transfer"},
	{Method: "POST", Path: authzMachine("file-transfers/{id}/tickets"), Class: authzProject, Body: authzEmpty, Resource: "transfer"},
	{Method: "POST", Path: authzMachine("file-transfers/{id}/prepare"), Class: authzProject, Body: authzEmpty, Resource: "transfer"},
	{Method: "POST", Path: authzMachine("file-transfers/{id}/commit"), Class: authzProject, Body: authzEmpty, Resource: "transfer"},
	{Method: "POST", Path: authzMachine("file-transfers/{id}/release"), Class: authzProject, Body: authzEmpty, Resource: "transfer"},
	{Method: "GET", Path: authzMachine("file-transfers/{id}/stream"), Class: authzProject, Socket: filestreamrelay.BrowserProtocol, Resource: "transfer"},
	{Method: "POST", Path: authzMachine("reboot-retire"), Class: authzProject, Body: `{"registration_id":"` + hex32a + `","key":"authz-matrix","process_state_loss_acknowledged":true}`, ProbeMayRefuse: "the fixture holds no recovery root registration; absence is 403"},
	{Method: "GET", Path: authzMachine("reboot-collect/{id}"), Class: authzProject, Machine: "reboot-machine", Resource: "reboot-collection"},
	{Method: "POST", Path: authzMachine("reboot-collect"), Class: authzProject, Body: `{"registration_id":"` + hex32a + `","key":"authz-matrix","storage_loss_acknowledged":true}`, ProbeMayRefuse: "the fixture holds no recovery root registration; absence is 403"},
	// Desktop relay (desktop.go).
	{Method: "POST", Path: authzMachine("desktops"), Class: authzProject, Body: `{"key":"authz-matrix","mode":"control"}`},
	{Method: "GET", Path: authzMachine("desktops/{id}"), Class: authzProject, Resource: "desktop"},
	{Method: "DELETE", Path: authzMachine("desktops/{id}"), Class: authzProject, Body: authzEmpty, Resource: "desktop"},
	{Method: "POST", Path: authzMachine("desktops/{id}/tickets"), Class: authzProject, Body: authzEmpty, Resource: "desktop"},
	{Method: "GET", Path: authzMachine("desktops/{id}/attach"), Class: authzProject, Socket: desktoprelay.BrowserProtocol, Resource: "desktop"},
	// Terminal relay (terminal.go).
	{Method: "POST", Path: authzMachine("terminals"), Class: authzProject, Body: `{"key":"authz-matrix","open_spec":{"rows":24,"cols":80,"idle_timeout_ms":60000,"max_lifetime_ms":3600000}}`},
	{Method: "GET", Path: authzMachine("terminals/{id}"), Class: authzProject, Resource: "terminal"},
	{Method: "POST", Path: authzMachine("terminals/{id}/tickets"), Class: authzProject, Body: `{"mode":"control"}`, Resource: "terminal"},
	{Method: "GET", Path: authzMachine("terminals/{id}/attach"), Class: authzProject, Socket: terminalProtocol, Resource: "terminal"},
}

// authzGhostIDRoutes are the only {id} routes probed with a placeholder id
// instead of a real fixture record (finding SEC-09). Each names why the
// fixture holds no such record; every other {id} route must name a Resource so
// the "real" and "cross-real" isolation variants hit a live project-A row.
var authzGhostIDRoutes = map[string]string{
	"GET " + authzMachine("checkpoint-resume-disposals/{id}"): "a resume disposal needs a resumed checkpoint with a retired resume helper; the fixture holds none, so absence is 403",
}

// authzProbeNotFound lists authorized probes that may answer 404 not_found
// with the reason (finding SEC-17). The router answers 404 not_found for an
// unrouted path, so an unlisted 404 means the matrix entry no longer reaches
// a handler. Keep it empty unless a handler itself answers 404 for a real,
// authorized request.
var authzProbeNotFound = map[string]string{}

const (
	hex32a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	hex64a = hex32a + hex32a
)

// authzNodeRedeemPaths are node routes authenticated by one-shot tokens rather
// than by a client certificate.
var authzNodeRedeemPaths = map[string]bool{"/v1/node-enrollments/redeem": true, "/v1/node-certificate-recoveries/redeem": true}

// authzNodeSockets maps node WebSocket routes to their subprotocols.
var authzNodeSockets = map[string]string{
	"/v1/nodes/preview-relay":     previewrelay.ControlProtocol,
	"/v1/nodes/preview-data":      previewrelay.DataProtocol,
	"/v1/nodes/file-stream-relay": filestreamrelay.ControlProtocol,
	"/v1/nodes/file-stream-data":  filestreamrelay.DataProtocol,
	"/v1/nodes/desktop-relay":     desktoprelay.ControlProtocol,
	"/v1/nodes/desktop-data":      desktoprelay.DataProtocol,
	"/v1/nodes/terminal-relay":    "shapebox-node-terminal-v1",
}

// authzNonRouteTokens are lowercase literals compared against identifiers in
// the dispatcher sources that are not path segments. Each must be justified.
var authzNonRouteTokens = map[string]string{
	"cors":        "terminal metadata Sec-Fetch-Mode value",
	"empty":       "terminal metadata Sec-Fetch-Dest value",
	"same-origin": "terminal metadata Sec-Fetch-Site value",
	"cross-site":  "rejected terminal Sec-Fetch-Site value",
	"after":       "node and machine inventory page query parameter",
	"id":          "machine inventory exact lookup query parameter (machines.go)",
	"view":        "machine inventory page query parameter (machines.go)",
	"code":        "OIDC callback query parameter (oidc.go), not a path segment",
	"error":       "OIDC callback query parameter (oidc.go), not a path segment",
	"iss":         "OIDC callback query parameter (oidc.go), not a path segment",
	"limit":       "node and machine inventory page query parameter",
	"node":        "publication credential holder listing query parameter (publication_holders.go), not a path segment",
	"true":        "value of the holder listing's rotation_due query parameter (publication_holders.go), not a path segment",
	"state":       "OIDC callback query parameter (oidc.go), not a path segment",
	"write":       "file stream relay attachment action (file_stream.go), not a path segment",
}

type authzSources struct {
	paths    []string // every string literal beginning with /v1/
	segments []string // literals compared with identifiers/indexes or switch cases
	suffixes []string // strings.HasSuffix literals beginning with /
}

var authzToken = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

// dispatcherSources parses the non-test Go sources of this package and
// extracts every literal that can participate in path routing.
func dispatcherSources(t *testing.T) authzSources {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	paths, segments, suffixes := map[string]bool{}, map[string]bool{}, map[string]bool{}
	fset := token.NewFileSet()
	literal := func(e ast.Expr) (string, bool) {
		b, ok := e.(*ast.BasicLit)
		if !ok || b.Kind != token.STRING {
			return "", false
		}
		v, err := strconv.Unquote(b.Value)
		return v, err == nil
	}
	operand := func(e ast.Expr) bool {
		switch e.(type) {
		case *ast.Ident, *ast.IndexExpr:
			return true
		}
		return false
	}
	parsed := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		parsed++
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.BasicLit:
				if v, ok := literal(x); ok && strings.HasPrefix(v, "/v1/") {
					paths[v] = true
				}
			case *ast.BinaryExpr:
				if x.Op != token.EQL && x.Op != token.NEQ {
					break
				}
				for _, pair := range [][2]ast.Expr{{x.X, x.Y}, {x.Y, x.X}} {
					if v, ok := literal(pair[1]); ok && operand(pair[0]) && authzToken.MatchString(v) {
						segments[v] = true
					}
				}
			case *ast.SwitchStmt:
				if x.Tag == nil || !operand(x.Tag) {
					break
				}
				for _, stmt := range x.Body.List {
					for _, e := range stmt.(*ast.CaseClause).List {
						if v, ok := literal(e); ok && authzToken.MatchString(v) {
							segments[v] = true
						}
					}
				}
			case *ast.CallExpr:
				sel, ok := x.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "HasSuffix" || len(x.Args) != 2 {
					break
				}
				if v, ok := literal(x.Args[1]); ok && strings.HasPrefix(v, "/") {
					suffixes[v] = true
				}
			}
			return true
		})
	}
	if parsed < 20 {
		t.Fatalf("parsed only %d dispatcher sources", parsed)
	}
	keys := func(m map[string]bool) []string {
		out := make([]string, 0, len(m))
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	return authzSources{keys(paths), keys(segments), keys(suffixes)}
}

// authzIsNodePath reports whether an exact /v1/ literal is a node (mTLS or
// redeem-token) route rather than a browser route.
func authzIsNodePath(p string) bool {
	return authzNodeRedeemPaths[p] || (strings.HasPrefix(p, "/v1/nodes/") && len(p) > len("/v1/nodes/") && !strings.HasSuffix(p, "/") && !strings.HasSuffix(p, "-"))
}

// authzNodePaths returns every exact node route literal found in the sources.
func authzNodePaths(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, p := range dispatcherSources(t).paths {
		if authzIsNodePath(p) {
			out = append(out, p)
		}
	}
	return out
}

func TestAuthzMatrixCoversEveryDispatcherRoute(t *testing.T) {
	src := dispatcherSources(t)
	nodePaths := authzNodePaths(t)
	templateSegments := map[string]bool{}
	seen := map[string]bool{}
	for _, r := range authzRoutes {
		if seen[r.name()] {
			t.Fatalf("duplicate matrix route %s", r.name())
		}
		seen[r.name()] = true
		if !strings.HasPrefix(r.Path, "/v1/") {
			t.Fatalf("matrix route outside /v1/: %s", r.name())
		}
		if r.mutation() != (r.Body != "") {
			t.Fatalf("matrix route body/method mismatch: %s", r.name())
		}
		for _, s := range strings.Split(r.Path, "/") {
			templateSegments[s] = true
		}
	}
	for _, p := range nodePaths {
		for _, s := range strings.Split(p, "/") {
			templateSegments[s] = true
		}
	}
	for _, p := range src.paths {
		if authzIsNodePath(p) {
			continue
		}
		covered := false
		for _, r := range authzRoutes {
			if r.Path == p || strings.HasPrefix(r.Path, p) {
				covered = true
				break
			}
		}
		for _, n := range nodePaths {
			if strings.HasPrefix(n, p) && strings.HasSuffix(p, "-") {
				covered = true
			}
		}
		if !covered {
			t.Errorf("dispatcher literal %q is not covered by authzRoutes; add the route to the authorization matrix", p)
		}
	}
	for _, s := range src.suffixes {
		covered := false
		for _, r := range authzRoutes {
			if strings.HasSuffix(r.Path, s) {
				covered = true
			}
		}
		for _, p := range nodePaths {
			if strings.HasSuffix(p, s) {
				covered = true
			}
		}
		if !covered {
			t.Errorf("dispatcher suffix %q is not covered by authzRoutes", s)
		}
	}
	for _, s := range src.segments {
		if templateSegments[s] {
			continue
		}
		if _, ok := authzNonRouteTokens[s]; ok {
			continue
		}
		t.Errorf("dispatcher segment %q is not a segment of any authzRoutes path; add the route to the authorization matrix or justify it in authzNonRouteTokens", s)
	}
	// Stale allowlist entries hide future routes; keep the list exact.
	used := map[string]bool{}
	for _, s := range src.segments {
		used[s] = true
	}
	for s := range authzNonRouteTokens {
		if !used[s] {
			t.Errorf("authzNonRouteTokens entry %q no longer appears in dispatcher sources", s)
		}
		if templateSegments[s] {
			t.Errorf("authzNonRouteTokens entry %q is also a route segment", s)
		}
	}
	for path, protocol := range authzNodeSockets {
		if !authzIsNodePath(path) || protocol == "" {
			t.Errorf("invalid node socket %s", path)
		}
	}
	for _, r := range authzRoutes {
		ghost, isGhost := authzGhostIDRoutes[r.name()]
		switch {
		case !strings.Contains(r.Path, "{id}"):
			if r.Resource != "" || isGhost {
				t.Errorf("%s has no {id} but names a Resource or ghost-id reason", r.name())
			}
		case r.Resource == "" && !isGhost:
			t.Errorf("%s probes a placeholder {id}: seed a real fixture record and name it in Resource, or justify it in authzGhostIDRoutes (SEC-09)", r.name())
		case r.Resource != "" && isGhost:
			t.Errorf("%s names both a Resource and a ghost-id reason", r.name())
		case isGhost && r.ProbeMayRefuse != ghost:
			t.Errorf("%s probes a ghost id; its authorized probe must document the refusal with the ghost-id reason", r.name())
		}
	}
	for name := range authzGhostIDRoutes {
		if !seen[name] {
			t.Errorf("authzGhostIDRoutes entry %q is not a matrix route", name)
		}
	}
	for name, reason := range authzProbeNotFound {
		if !seen[name] || reason == "" {
			t.Errorf("authzProbeNotFound entry %q is not a matrix route or has no reason", name)
		}
	}
	if len(authzRoutes) < 100 || len(nodePaths) < 100 {
		t.Fatalf("matrix unexpectedly small: %d browser routes, %d node routes", len(authzRoutes), len(nodePaths))
	}
	t.Logf("matrix: %d browser routes, %d node routes, %d dispatcher path literals, %d segment literals", len(authzRoutes), len(nodePaths), len(src.paths), len(src.segments))
}
