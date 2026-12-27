#!/usr/bin/env bash
# Run only disposable test binaries. Never connect to a configured application DB.
set -euo pipefail
umask 077
cd "$(git rev-parse --show-toplevel)"
context=${1:?pass the name of a local Docker context}
[[ $# == 1 && $context =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]]
# Resolve once, then use an empty client configuration on that local socket.
endpoint=$(docker context inspect "$context" --format '{{.Endpoints.docker.Host}}')
[[ $endpoint == unix:///* && -S ${endpoint#unix://} ]]
for name in $(compgen -e); do
  case "$name" in PG*|DOCKER_*|SHAPEBOX_TEST_*) unset "$name";; esac
done
image=alpine@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
[[ $(initdb --version) == *" 16."* ]]
tmp=$(mktemp -d "${SHAPEBOX_SCRATCH:-/tmp}/sb-joint.XXXXXXXX")
engine() { docker --config "$tmp/docker" --host "$endpoint" "$@"; }
cleanup() {
  local failed=0
  # The test parent may kill its child before the inner trap runs.
  for idfile in "$tmp"/cid-*; do
    [[ -s $idfile ]] || continue
    cid=$(cat "$idfile") || failed=1
    if [[ $cid =~ ^[0-9a-f]{64}$ ]] && engine container inspect "$cid" >/dev/null 2>&1; then
      engine rm -f "$cid" >/dev/null || failed=1
    fi
  done
  if [[ -f $tmp/db/postmaster.pid ]]; then
    pg_ctl -D "$tmp/db" -m fast -w stop || return 1
  fi
  rm -rf "$tmp" || failed=1
  return "$failed"
}
trap 'status=$?; cleanup || status=1; exit "$status"' EXIT
# Check identity pins and qualified responses before starting any child or database.
go test -tags integration -count=1 -v -run '^Test(PairedChallenge|JointClientIdentityPin|JointWorkerFrames|JointWorkerCompletion|PairedReviewWindow|PairedInventoryRevalidation|PairedInventoryQualifiedPlanResponse)$' ./internal/nodeteardown ./internal/teardownproof |
  tee "$tmp/identity"
grep -q '^--- PASS: TestJointClientIdentityPin (' "$tmp/identity"
grep -q '^--- PASS: TestPairedReviewWindow (' "$tmp/identity"
grep -q '^--- PASS: TestPairedInventoryQualifiedPlanResponse (' "$tmp/identity"
for name in history review pre-apply; do
  grep -Eq "^[[:space:]]+--- PASS: TestPairedChallenge/$name [(]" "$tmp/identity"
done
for name in exact short trailing signed_error changed_request wrong_key canceled wrong_pin empty_purpose unbounded; do
  for prefix in '' pre_apply/; do
    grep -Eq "^[[:space:]]+--- PASS: TestPairedInventoryQualifiedPlanResponse/${prefix}exchange/$name [(]" "$tmp/identity"
  done
done
for name in fresh replayed_response wrong_purpose v1_response different_certificate different_sequence different_challenge non-plan_refresh signed_error \
  different_{plan,signature,plan_file,intent,complete,data_identity,request,graph,response_key}; do
  for prefix in '' pre_apply/; do
    grep -Eq "^[[:space:]]+--- PASS: TestPairedInventoryQualifiedPlanResponse/$prefix$name [(]" "$tmp/identity"
  done
done
grep -Eq '^[[:space:]]+--- PASS: TestPairedInventoryQualifiedPlanResponse/pre_apply/unqualified [(]' "$tmp/identity"
grep -q '^--- PASS: TestPairedInventoryRevalidation (' "$tmp/identity"
for name in valid direct direct_outage direct_replay direct_changed_successor direct_wrong_qualification direct_shared_key direct_missing_issuer direct_ambiguous changed_admin changed_approval changed_audit_tip demotion final_authority_outage final_signed_error; do
  grep -Eq "^[[:space:]]+--- PASS: TestPairedInventoryRevalidation/$name [(]" "$tmp/identity"
done
for name in private_key CSR leaf_node CA server_URL server_CA duplicate_node sequence node_CA_hash trailing_certificate trailing_key; do
  grep -Eq "^[[:space:]]+--- PASS: TestJointClientIdentityPin/$name [(]" "$tmp/identity"
done
grep -q '^--- PASS: TestJointWorkerFrames (' "$tmp/identity"
for name in short exact extra malformed excess_space hidden_frame; do
  grep -Eq "^[[:space:]]+--- PASS: TestJointWorkerFrames/$name [(]" "$tmp/identity"
done
grep -q '^--- PASS: TestJointWorkerCompletion (' "$tmp/identity"
for name in initial resumed null empty unknown malformed duplicate short_certificate early late certificate operation digest action; do
  grep -Eq "^[[:space:]]+--- PASS: TestJointWorkerCompletion/$name [(]" "$tmp/identity"
done
# The process test starts its own children with private inputs.
go test -race -count=1 -v -run '^TestQualified(IssuerInput|Custody(Process|Reopen|Changes|FinalLookup))$' ./internal/machines |
  tee "$tmp/custody"
grep -q '^--- PASS: TestQualifiedIssuerInput (' "$tmp/custody"
for name in fresh_scope cancelled_after_refresh stale_selector closed_selector missing_authority \
  authority_error selector_replaced_during_fetch closed_anchor signed_refresh_timeout replayed_refresh_signature \
  selector_lost_during_refresh anchor_lost_during_refresh cancelled_before_refresh cancelled_during_refresh; do
  grep -Eq "^[[:space:]]+--- PASS: TestQualifiedIssuerInput/$name [(]" "$tmp/custody" || {
    echo "Missing pass for TestQualifiedIssuerInput/$name" >&2
    exit 1
  }
done
for name in Process Reopen Changes FinalLookup \
  Reopen/{wrong_key,wrong_digest,wrong_installation,wrong_challenge,missing_current,missing_scope,missing_signer,unavailable_current,stale_selector,different_anchor} \
  Changes/{wrong_pin,pin_changed_while_signing,pin_changed_after_second_scope,stale_scope,scope_changed_while_signing,final_scope_error,final_digest_error} \
  Changes/{selector,anchor}_replaced_during_{scope,signing,final_digest} \
  Changes/{signer_failed,cancelled_before_reply,cancelled_during_signing} \
  FinalLookup/{before_expiry,at_expiry}; do
  grep -Eq "^[[:space:]]*--- PASS: TestQualifiedCustody$name [(]" "$tmp/custody" || {
    echo "Missing pass for TestQualifiedCustody$name" >&2
    exit 1
  }
done
mkdir "$tmp/docker"
arch=$(engine image inspect "$image" --format '{{.Architecture}}')
[[ $arch == amd64 || $arch == arm64 ]]
GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go test -tags integration -c -o "$tmp/" \
  ./internal/hostruntime ./internal/nodeteardown ./internal/machines
mkdir -p "$tmp/hostruntime/testdata" "$tmp/nodeteardown"
cp internal/hostruntime/testdata/reboot-v3-contract.json "$tmp/hostruntime/testdata/"
# The child inherits no database URL. Stream only the selected executables and
# fixture directory into a private tmpfs. No host paths or sockets are mounted.
printf '#!/bin/bash\nendpoint=%q\nimage=%q\n' "$endpoint" "$image" > "$tmp/child"
cat >> "$tmp/child" <<'CHILD'
set -euo pipefail
cd "$(dirname "$0")"
engine() { docker --config "$PWD/docker" --host "$endpoint" "$@"; }
case "${1-}" in
  approval-0|approval-1|approval-0-refuse|approval-1-refuse)
    slot=0 uid=61004 refuse=0
    if [[ $1 == approval-1* ]]; then slot=1 uid=61005; fi
    if [[ $1 == *-refuse ]]; then refuse=1; fi
    cid=$(cat cid-approvals)
    [[ $cid =~ ^[0-9a-f]{64}$ ]]
    # Only the UID, public key, digest receipt and signature go back on fd 3. Keep test
    # diagnostics off the wire and pass no host or container settings.
    exec docker --config "$PWD/docker" --host "$endpoint" exec -i \
      --user "$uid:$uid" -w /approvals "$cid" sh -ec '
      exec env -i SHAPEBOX_TEST_APPROVER_SLOT="$1" SHAPEBOX_TEST_APPROVAL_REFUSE="$2" \
        SHAPEBOX_TEST_ISOLATED_APPROVAL=1 ./machines.test -test.run=^TestDetachedApprovalChild$ \
        -test.timeout=60s 3>&1 1>&2
    ' sh "$slot" "$refuse" >&3;;
esac
binary=./hostruntime.test
config_mount=/etc
case "${1-}" in
  "") fixture=TestTeardownJointOrdinaryFixture;;
  assignment-roles) binary=./machines.test; fixture=TestAssignmentIsolation;;
  ordinary-review) config_mount=/etc/shapebox-services; fixture=TestTeardownOrdinaryFixture;;
  composed-review) fixture=TestTeardownOrdinaryComposedFixture;;
  paired-review) fixture=TestTeardownPairedComposedFixture;;
  paired) fixture=TestTeardownJointPairedFixture;;
  warm) fixture=TestTeardownJointWarmFixture;;
  mixed-assignment) fixture=TestTeardownJointMixedAssignmentFixture;;
  four) fixture=TestTeardownJointFourOwnerFixture;;
  retained-pair) binary=./nodeteardown.test; fixture=TestTeardownRetainedPairChild;;
  enrolled-directory) binary=./nodeteardown.test; fixture=TestTeardownEnrolledDirectoryChild;;
  cold-directory) binary=./nodeteardown.test; fixture=TestTeardownColdDirectoryChild;;
  *) exit 2;;
esac
case "${1-}" in
  assignment-roles|ordinary-review|composed-review|paired-review) unset SHAPEBOX_TEST_REFRESH_KEY;;
  *) [[ $SHAPEBOX_TEST_REFRESH_KEY =~ ^[0-9a-f]{64}$ ]];;
esac
cid=$(engine run -d --cidfile "$PWD/cid-$$" --rm --pull=never --network none --read-only \
  --memory 1g --cpus 2 --security-opt no-new-privileges \
  --tmpfs /root:exec,mode=0700,size=512m --tmpfs /tmp:exec,mode=1777,size=768m \
  --tmpfs "$config_mount:mode=0700,size=16m" --tmpfs /opt:mode=0700,size=8m \
  --tmpfs /var/lib:mode=0700,size=512m \
  -e SHAPEBOX_TEST_REFRESH_KEY -e HOME=/root -e TMPDIR=/root -e SHAPEBOX_CHECKPOINT_TEST_PARENT=/root -e SHAPEBOX_TEST_ISOLATED_TEARDOWN=1 \
  "$image" sleep 180)
trap 'engine rm -f "$cid" >/dev/null' EXIT
if [[ $binary == ./machines.test ]]; then
  files=(machines.test)
else
  files=(hostruntime.test nodeteardown.test hostruntime nodeteardown)
fi
COPYFILE_DISABLE=1 tar cf - "${files[@]}" |
  engine exec -i -w /tmp "$cid" tar xf -
if [[ $config_mount == /etc ]]; then
  engine exec "$cid" sh -ec 'head -c 16 /dev/urandom | od -An -tx1 | tr -d " " > /etc/machine-id'
fi
if [[ $binary == ./machines.test ]]; then
  engine exec -w /tmp "$cid" chmod 0755 machines.test
else
  engine exec -w /tmp "$cid" chmod 0755 nodeteardown.test
fi
engine exec -i -w /tmp "$cid" "$binary" -test.run="^${fixture}$" -test.v -test.timeout=150s
CHILD
chmod 700 "$tmp/child"
# Separate unprivileged roles run before any fixture database exists.
"$tmp/child" assignment-roles | tee "$tmp/roles"
if grep -Fq -- '--- SKIP:' "$tmp/roles"; then exit 1; fi
for role in TestAssignmentIsolation{,/issuer,/custodian,/witness,/initial,/restart,/after_issuer,/after_custodian,/after_witness,/successor,/successor_restart}; do
  grep -Fq -- "--- PASS: $role (" "$tmp/roles"
done
# Each parent invokes its comparator once per initial and restarted workspace.
for mode in ordinary composed; do
  parent=TestTeardownOrdinaryFixture
  child=TestTeardownOrdinaryComparator
  if [[ $mode == composed ]]; then
    parent=TestTeardownOrdinaryComposedFixture
    child=TestTeardownOrdinaryComposed
  fi
  "$tmp/child" "$mode-review" | tee "$tmp/review"
  if grep -Fq -- '--- SKIP:' "$tmp/review"; then exit 1; fi
  for name in "$parent" "$parent/initial" "$parent/restarted"; do
    grep -Fq -- "--- PASS: $name (" "$tmp/review"
  done
  for name in "$child" "$child/stable" "$child/late_terminal" "$child/late_paired_history"; do
    [[ $(grep -Fc -- "--- PASS: $name (" "$tmp/review") == 2 ]]
  done
done
# Exercise installed profile changes with both ordinary and mixed history.
"$tmp/child" paired-review | tee "$tmp/review"
if grep -Fq -- '--- SKIP:' "$tmp/review"; then exit 1; fi
for name in TestTeardownPairedComposedFixture{,/ordinary,/ordinary_and_warm}; do
  grep -Fq -- "--- PASS: $name (" "$tmp/review"
done
for name in TestTeardownPairedComposed{,/stable,/installed_profile_drift_during_repeat,/stable_after_restoration}; do
  [[ $(grep -Fc -- "--- PASS: $name (" "$tmp/review") == 2 ]]
done
# Provision once before the disposable database. Each approval runs a
# fresh process. The outer trap also handles a killed test coordinator.
# Start the safety timer before PostgreSQL setup and race compilation.
# Leave four minutes beyond the Go suite timeout. EXIT removes it early.
suite_minutes=16
approval_seconds=$(( (suite_minutes + 4) * 60 ))
approvals=$(engine run -d --cidfile "$tmp/cid-approvals" --rm --pull=never \
  --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
  --memory 512m --cpus 1 --tmpfs /approvals:exec,mode=0755,size=256m "$image" sleep "$approval_seconds")
engine exec -i "$approvals" sh -ec 'cat > /approvals/machines.test && chmod 0555 /approvals/machines.test' < "$tmp/machines.test"
# Require a specific refusal before a key is advertised. A broken launcher
# or an unrelated child error cannot satisfy the check.
for fault in swapped-first swapped-second extra-environment; do
  uid=61004 slot=1 expected='wrong approval account'
  case "$fault" in
    swapped-second) uid=61005 slot=0;;
    extra-environment) slot=0 expected='unexpected approval environment';;
  esac
  if engine exec --user "$uid:$uid" -w /approvals "$approvals" sh -ec '
    slot=$1 fault=$2
    set -- "SHAPEBOX_TEST_APPROVER_SLOT=$slot" SHAPEBOX_TEST_ISOLATED_APPROVAL=1
    if [ "$fault" = extra-environment ]; then set -- "$@" UNEXPECTED_FIXTURE_FIELD=1; fi
    exec env -i "$@" ./machines.test -test.run=^TestDetachedApprovalChild$ -test.timeout=10s 3>&1 1>&2
  ' sh "$slot" "$fault" >"$tmp/key" 2>"$tmp/refusal"; then
    echo "Unexpected approval for $fault" >&2
    exit 1
  fi
  [[ ! -s $tmp/key ]]
  grep -Fq "$expected" "$tmp/refusal"
  echo "Approval refused before key generation: $fault"
done
initdb -U postgres --no-locale -E UTF8 --auth-local=trust --auth-host=reject -D "$tmp/db" > "$tmp/init.log"
pg_ctl -D "$tmp/db" -l "$tmp/pg.log" -o "-h '' -p 5432 -k '$tmp'" -w start
createdb -h "$tmp" -p 5432 -U postgres shapebox_test
export SHAPEBOX_TEST_DATABASE_URL="postgres://postgres@/shapebox_test?host=$tmp&sslmode=disable"
export SHAPEBOX_TEST_INVENTORY_CHILD="$tmp/child"
# TestRestartSelectorPublisher runs only as a child with private inputs.
# The full inventory suite took 492 seconds before adding two independent
# disclosures. The extended SQL case has three minutes including its
# post-review probes. Child and individual challenge deadlines are unchanged.
go test -tags integration -race -count=1 -v -timeout="${suite_minutes}m" -run '^Test(PairedRequestSigner|PairedReservation(Restart|Authority|Loss|Provision)|PairedHTTPPublication|PairedServiceDelivery|PairedDeliveryAdmissionDuringPublication|PairedHistoryHandler|PairedChallengeHandlerRefusals|PairedServiceSession|PairedSupervisor(Approval|Provision)|CustodianChallengeDeadline|AssignmentStream|AssignmentExchange|AssignmentReplay|AssignmentRetention|AssignmentInputs|AssignmentSnapshot|PublishColdSuccessor|ColdSuccessorInputs|ColdSuccessorStream|RestartSelectorPublication|AssignmentCustodyBootstrap|AssignmentCustodyProcess|AssignmentCustodyReopen|AssignmentCustodySocket|AssignmentCustodyAuthority|AssignmentDestination|AssignmentIssuerAnchor|AssignmentIssuerRecord(Bounds)?|DetachedTeardownApprovalRefusal|TeardownAssignmentIssuerRestart|TeardownPairedIssuerRestart|QualifiedSelectorFile|QualifiedIssuerSelector(Matches)?|Teardown(CommitmentStream|(Mixed|Ordinary)InventoryNodeReview|InventoryRevalidation|InventoryHandoffIssuerSnapshot|PairedRevalidation|ExportTwoAdministrators|ExportSuccessor|ColdInstallationSource|ColdPairedHandoff|ColdProcessHandoff|ColdRetainedHandoff|RetainedDisclosurePair|EnrolledRetainedPair|ExportCommit|QualifiedClient|Joint(HTTPS(Qualified|Locked)Inventory|(Ordinary|Paired|Warm|FourOwner|MixedAssignment)Inventory|ColdPairedHandoff|ColdProcessHandoff|Enrolled(Ordinary|Paired)(Handoff|Retained))))$' ./internal/machines |
  tee "$tmp/result"
for name in once changed foreign before during canceled error; do
  grep -Eq "^[[:space:]]+--- PASS: TestPairedRequestSigner/$name [(]" "$tmp/result"
done
for name in success unprovisioned unreserved short write flush cancel provision_lost; do
  grep -Eq "^[[:space:]]+--- PASS: TestPairedHTTPPublication/$name [(]" "$tmp/result"
done
for name in request_deadline supervisor_deadline expired_request unbounded_request canceled_request canceled_supervisor cancel_during_signing wrong_key wrong_client wrong_expected wrong_purpose wrong_observation bad_signature publish_failure; do
  grep -Eq "^[[:space:]]+--- PASS: TestPairedServiceDelivery/$name [(]" "$tmp/result"
done
for name in PairedDeliveryAdmissionDuringPublication PairedHistoryHandler/missing_database PairedChallengeHandlerRefusals/missing_custody; do
  grep -Eq "^[[:space:]]*--- PASS: Test$name [(]" "$tmp/result"
done
for name in Restart Authority Provision Loss Loss/before_issue Loss/during_issue Loss/during_publish; do
  grep -Eq "^[[:space:]]*--- PASS: TestPairedReservation$name [(]" "$tmp/result"
done
for name in eleven replay stage selector retained readmission failure invalid_signature canceled concurrent; do
  grep -Eq "^[[:space:]]+--- PASS: TestPairedServiceSession/$name [(]" "$tmp/result"
done
grep -Eq '^--- PASS: TestPairedSupervisorProvision [(]' "$tmp/result"
for name in enrollment sequence locked_review response_key witness admin record observation; do
  grep -Eq "^[[:space:]]+--- PASS: TestPairedSupervisorApproval/$name [(]" "$tmp/result"
done
engine rm -f "$approvals" >/dev/null
grep -Fq 'detached approval pair verified under Linux UIDs 61004 and 61005' "$tmp/result"
for name in CustodianChallengeDeadline AssignmentCustodyBootstrap AssignmentCustodyProcess AssignmentCustodyReopen AssignmentCustodySocket AssignmentCustodyAuthority AssignmentDestination AssignmentIssuerAnchor AssignmentIssuerRecord AssignmentIssuerRecordBounds TeardownAssignmentIssuerRestart TeardownPairedIssuerRestart RestartSelectorPublication QualifiedSelectorFile QualifiedIssuerSelector QualifiedIssuerSelectorMatches TeardownInventoryRevalidation TeardownInventoryHandoffIssuerSnapshot TeardownExportTwoAdministrators; do
  grep -Eq "^--- PASS: Test$name [(]" "$tmp/result"
done
for refusal in swapped_signatures wrong_actor wrong_inventory changed_history first_refusal second_refusal; do
  grep -Fq -- "--- PASS: TestDetachedTeardownApprovalRefusal/$refusal (" "$tmp/result"
done
for purpose in review pre-apply; do
  grep -Fq -- "--- PASS: TestTeardownAssignmentIssuerRestart/$purpose (" "$tmp/result"
  grep -Fq -- "$purpose assignment issuer signatures rejected for the opposite purpose" "$tmp/result"
done
for group in custody signing; do
  grep -Fq -- "--- PASS: TestTeardownPairedIssuerRestart/$group (" "$tmp/result"
done
for scenario in initial stale recovered; do
  grep -Eq "^[[:space:]]+--- PASS: TestAssignmentCustodyProcess/$scenario [(]" "$tmp/result"
done
for scenario in stable missing unavailable installation challenge plan shared_key wrong_signature late_scope late_pin replacement canceled; do
  grep -Eq "^[[:space:]]+--- PASS: TestAssignmentCustodyReopen/$scenario [(]" "$tmp/result"
done
for scenario in invalid_path extra_bytes noncanonical short_signature oversize partial_cancel missing_EOF_deadline transport_cap invalid_signature fresh_after_failure; do
  grep -Eq "^[[:space:]]+--- PASS: TestAssignmentCustodySocket/$scenario [(]" "$tmp/result"
done
for scenario in fresh repeated stale_nonce installation challenge plan anchor wrong_key unavailable substituted_anchor shared_role_key unbounded late; do
  grep -Eq "^[[:space:]]+--- PASS: TestAssignmentCustodyAuthority/$scenario [(]" "$tmp/result"
done
grep -Fq 'interrupted assignment publication preserved both files without an anchor' "$tmp/result"
grep -Fq 'assignment publication refused collisions and reuse' "$tmp/result"
grep -Fq 'changed signed custody digest withheld the response before the final scope request' "$tmp/result"
grep -Fq 'restarted issuers withheld signed replies after original and restart command changes' "$tmp/result"
grep -Fq 'nine fresh assignment issuers checked one retained export' "$tmp/result"
grep -Fq 'restarted issuers withheld signed replies after either administrator demotion and reservation drift' "$tmp/result"

# The parent requires the child to pass after both locked SQL comparisons
# and the two position-specific refusals. A skipped parent cannot qualify.
grep -Eq '^--- PASS: TestTeardownEnrolledRetainedPair [(]' "$tmp/result"
for fault in missing plan decision data current_decision; do
  grep -Fq -- "--- PASS: TestTeardownRetainedPairChild/original_$fault (" "$tmp/result"
done
for fault in short_prefix wrong_receipt swapped_pins missing_target second_receipt_replaced during_first_next_receipt during_first_first_owner; do
  grep -Fq -- "--- PASS: TestTeardownRetainedPairChild/$fault (" "$tmp/result"
done
# Each cold handoff must finish its own isolated Linux observer.
for name in TestAssignmentStream/{verified,max_node,zero,short,empty_node,bad_node,long_node,missing_request_eof,refusal,bad_head,short_signature,late_cancel,cancel,missing_reply_eof,oversize,malformed,duplicate,trailing,wrong_node,wrong_key,replay,invalid_signature} \
  TestAssignmentExchange/{verified,missing,duplicate,wrong_node,late_pin,peer_failure,late_cancel} \
  TestAssignmentReplay/{stable,missing,nonempty,reinit,zero_key,wrong_key,zero_nonce,unsafe_parent,unsafe_marker,symlink,hardlink,alias,canceled,nested,callback_error,late_cancel,late_parent,late_record,late_marker,full} \
  TestAssignmentRetention/{before,after,missing_predecessor,missing_successor,occupied_predecessor,occupied_successor,unsafe_parent,unsafe_file,wrong_predecessor,equal_pin,zero_bootstrap,zero_successor,stale_phase,symlink,hardlink,truncated,canceled,callback_error,late_cancel,late_advance,late_predecessor,late_successor,late_parent} \
  TestAssignmentInputs/{stable,missing,noncanonical,extra,wrong_digest,wrong_pin,wrong_witness,inventory_overlap,execution_overlap,shared_roles,rollback,symlink,hardlink,unsafe_file,unsafe_parent,canceled,late_cancel,late_exchange,late_parent,late_rewrite,late_mode} \
  TestAssignmentSnapshot/{stable,noncanonical,changed_actor,oversize,invalid_row,truncated_chain,wrong_head,wrong_node,wrong_generation,wrong_prefix,rollback,stale_digest,truncated,trailing,symlink,hardlink,unsafe_parent,unsafe_file,observer,zero_nonce,canceled,sign_failure,wrong_signature,late_cancel,late_exchange,late_parent,late_rewrite,late_mode} \
  TestPublishColdSuccessor{,/exact,/occupied,/unsafe_parent,/shared_key,/gap,/expired,/early_refusal,/late_refusal,/cancel,/late_cancel,/race_create,/exchange,/rewrite,/mode,/parent_exchange} \
  TestTeardownColdProcessHandoff/process_restart/{missing_approval,wrong_successor,late_witness,late_admin,late_snapshot,interrupt,stale_phase,late_retention,cross_phase_replay,exact}; do
  grep -Fq -- "--- PASS: $name (" "$tmp/result"
done
for name in TestTeardownCommitmentStream{,/ok,/actor,/key,/refuse,/cancel,/reflected,/wrong_nonce,/short,/extra,/missing_eof} \
  TestColdSuccessorStream{,/verified,/zero,/short,/long,/missing_request_eof,/missing_reply_eof,/cancel,/oversize,/duplicate,/trailing,/short_signature,/invalid_signature} \
  TestColdSuccessorInputs/{digest,witness}/{stable,alias,missing,short,long,closed,cancel,exchange,rewrite,mode,parent_exchange} \
  TestTeardownColdProcessHandoff{,/process_restart,/lost_reply,/pin_drift,/seed_drift} TestTeardownJointColdProcessHandoff; do
  grep -Fq -- "--- PASS: $name (" "$tmp/result"
done
for scenario in process_restart lost_reply pin_drift seed_drift; do
  [[ $(grep -c "cold handoff verified detached approvals scenario=$scenario joint=false$" "$tmp/result") == 1 ]]
  case "$scenario" in
    process_restart|lost_reply) challenges=29 ;;
    pin_drift|seed_drift) challenges=25 ;;
  esac
  [[ $(grep -c "cold enrollment revisions verified and missing approval refused scenario=$scenario joint=false challenges=$challenges$" "$tmp/result") == 1 ]]
done
[[ $(grep -c 'cold handoff verified detached approvals scenario=lost_reply joint=true$' "$tmp/result") == 1 ]]
[[ $(grep -c 'cold enrollment revisions verified and missing approval refused scenario=lost_reply joint=true challenges=29$' "$tmp/result") == 1 ]]
for joint in false true; do
  grep -q "cold witness processes before=9 after=11 joint=$joint$" "$tmp/result"
done
for name in TestTeardownJointColdPairedHandoff{,/exact,/drift_after_commit}; do
  grep -Eq "^[[:space:]]*--- PASS: $name [(]" "$tmp/result"
done
[[ $(grep -Fc -- '--- PASS: TestTeardownColdDirectoryChild (' "$tmp/result") == 3 ]]
for name in TestTeardownColdPairedHandoff{,/exact,/missing_successor,/invalid_successor,/cancelled_after_commit,/replayed_custody,/late_custody_change,/recovery_custody_change}; do
  grep -Fq -- "--- PASS: $name (" "$tmp/result"
done
for name in TestTeardownColdRetainedHandoff{,/restart,/replaced_during_sign,/missing_at_recovery,/changed_at_recovery}; do
  grep -Fq -- "--- PASS: $name (" "$tmp/result"
done
for name in TestTeardownColdInstallationSource{,/predecessor,/successor,/stale_predecessor,/missing_approval,/rollback,/wrong_successor,/changed_local,/authority_refusal,/admin_demoted,/restored,/actor_demoted,/actor_restored,/late_actor_demoted,/late_admin_demoted,/late_append}; do
  grep -Fq -- "--- PASS: $name (" "$tmp/result"
done
for name in TestTeardownRetainedDisclosurePair/custody{,/stable,/replay,/reordered,/changed_successor,/final_refusal,/final_cancel,/malformed_successor,/role_alias}; do
  grep -Fq -- "--- PASS: $name (" "$tmp/result"
done
for name in TestTeardownRetainedDisclosurePair{,/originals,/swapped_records,/swapped_approvals,/swapped_enrollment,/swapped_history,/swapped_requests}; do
  grep -Fq -- "--- PASS: $name (" "$tmp/result"
done
for name in TestTeardownExportSuccessor{,/retained_export,/retained_export/{node,plan,file,intent,completion,DATA,enrollment,first_approval,second_approval,body,signature,other_pair,successor,earlier_event,disclosure,short,extra,canceled},/retained_export/reviewer_{failed_source,canceled,duplicate_pins,count,negative_index,extra_index,plan_hash,receipt_hash,installation,changed_evidence}}; do
  grep -Fq -- "--- PASS: $name (" "$tmp/result"
done
grep -q '^--- PASS: TestTeardownExportCommit (' "$tmp/result"
for scenario in rollback lost_commit_ack; do
  grep -Eq "^[[:space:]]+--- PASS: TestTeardownExportCommit/$scenario [(]" "$tmp/result"
done
for scenario in separate_installation_approvals enrollment-only_rollback prior_plan unassigned_plan other_node unassigned_node other_generation no_owners \
  not_deleted reservation_held duplicate_row duplicate_machine reused_owner reused_head \
  missing_project missing_machine missing_owner missing_head missing_stop_digest missing_delete_digest; do
  grep -Eq "^[[:space:]]+--- PASS: TestTeardownExportTwoAdministrators/$scenario [(]" "$tmp/result"
done
for scenario in stable first_admin_before first_admin_during second_admin_before second_admin_during custody_before custody_during; do
  grep -Fq -- "--- PASS: TestTeardownInventoryRevalidation/assignment_plan/pre_apply/$scenario (" "$tmp/result"
done
grep -Eq '^[[:space:]]+--- PASS: TestTeardownInventoryRevalidation/assignment_plan [(]' "$tmp/result"
for scenario in stale_record different_request replace_at_witness_4 replace_at_witness_8 stable; do
  grep -Eq "^[[:space:]]+--- PASS: TestTeardownInventoryRevalidation/assignment_plan/held_record/$scenario [(]" "$tmp/result"
done
grep -Fq 'issuer anchor recovered from independently pinned file' "$tmp/result"
for scenario in stale_anchor_pin replace_anchor_at_witness_4 replace_anchor_at_witness_8 swapped_approvals wrong_enrollment wrong_witness changed_successor stale_plan_pin replace_at_witness_4 replace_at_witness_8 stable; do
  grep -Eq "^[[:space:]]+--- PASS: TestTeardownInventoryRevalidation/assignment_plan/issuer_restart/$scenario [(]" "$tmp/result"
done
for history in Mixed Ordinary; do
  grep -Eq "^--- PASS: TestTeardown${history}InventoryNodeReview [(]" "$tmp/result"
  for scenario in bound last_custody_changed last_reply_plain; do
    grep -Eq "^[[:space:]]+--- PASS: TestTeardown${history}InventoryNodeReview/$scenario [(]" "$tmp/result"
  done
done
grep -q '^--- PASS: TestTeardownPairedRevalidation (' "$tmp/result"
for scenario in {requester,second}_disabled_before_{sign,reply}; do
  grep -Eq "^[[:space:]]+--- PASS: TestTeardownPairedRevalidation/$scenario [(]" "$tmp/result"
done
grep -q '^--- PASS: TestTeardownJointOrdinaryInventory (' "$tmp/result"
for scenario in single restart; do
  grep -Eq "^[[:space:]]+--- PASS: TestTeardownJointOrdinaryInventory/$scenario [(]" "$tmp/result"
done
grep -q 'joint assignment verified 76 witness processes through pre-apply mixed=true restart=false$' "$tmp/result"
for restart in false true; do
  grep -q "joint assignment verified 76 witness processes through pre-apply mixed=false restart=$restart$" "$tmp/result"
  grep -q "ordinary pre-apply verified three fresh responses under caller-held DATA restart=$restart$" "$tmp/result"
  grep -q "ordinary plan confirmed under a second DATA lock with three fresh signed challenges restart=$restart$" "$tmp/result"
done
grep -q 'detached enrollment observer verified both phases and withheld evidence without approval$' "$tmp/result"
grep -Eq '^--- PASS: TestTeardownJointHTTPSQualifiedInventory [(]' "$tmp/result"
grep -Fq 'qualified pre-apply verified after authenticated HTTPS approvals' "$tmp/result"
grep -Fq 'cold probe witnesses issuer=105 direct=38 first=14 second=12 qualified=64 for TestTeardownJointHTTPSQualifiedInventory' "$tmp/result"
grep -Eq '^--- PASS: TestTeardownJointHTTPSLockedInventory [(]' "$tmp/result"
grep -Fq 'independent cold plan enrollment first=144 second=144 service=72 for TestTeardownJointHTTPSLockedInventory' "$tmp/result"
grep -Fq 'service pre-apply refused after demotion and verified after restoration for TestTeardownJointHTTPSLockedInventory' "$tmp/result"
grep -q 'supervised HTTP delivered nine history replies and both qualified replies for TestTeardownJointHTTPSLockedInventory$' "$tmp/result"
grep -Fq 'HTTPS export completed locked service comparison with 241 issuer and 122 service challenges' "$tmp/result"
for fixture in HTTPSLockedInventory PairedInventory/detached PairedInventory/extended; do
  [[ $(grep -c "held supervisor record and marker through eleven replies and refused reuse for TestTeardownJoint$fixture$" "$tmp/result") == 1 ]]
done
for scenario in selector_custody qualified_issuer; do
  [[ $(grep -c "cold pair released with detached approvals for TestTeardownJointPairedInventory/$scenario$" "$tmp/result") == 1 ]]
  [[ $(grep -Ec "cold probe witnesses issuer=[1-9][0-9]* direct=[1-9][0-9]* first=[1-9][0-9]* second=[1-9][0-9]* qualified=[0-9]+ for TestTeardownJointPairedInventory/$scenario$" "$tmp/result") == 1 ]]
  grep -Eq "^[[:space:]]+--- PASS: TestTeardownJointPairedInventory/$scenario [(]" "$tmp/result"
done
for scenario in detached extended; do
  [[ $(grep -c "independent cold plan enrollment first=144 second=144 service=72 for TestTeardownJointPairedInventory/$scenario$" "$tmp/result") == 1 ]]
  [[ $(grep -c "cold pair released with detached approvals for TestTeardownJointPairedInventory/$scenario$" "$tmp/result") == 1 ]]
  [[ $(grep -c "service pre-apply refused after demotion and verified after restoration for TestTeardownJointPairedInventory/$scenario$" "$tmp/result") == 1 ]]
  grep -Eq "^[[:space:]]+--- PASS: TestTeardownJointPairedInventory/$scenario [(]" "$tmp/result"
done
grep -q 'paired Linux review used 221 witness processes for TestTeardownJointPairedFixture$' "$tmp/result"
grep -q 'extended enrollment witnesses direct=202 qualified=64$' "$tmp/result"
grep -q 'extended cold enrollment after fault probes first=228 second=226$' "$tmp/result"
grep -q 'cold enrollment challenges direct=78 first=144 second=144 service=72$' "$tmp/result"
grep -q 'detached cold comparison completed with 122 service enrollment challenges after restoration$' "$tmp/result"
for history in Warm FourOwner; do
  grep -q "paired Linux review used 125 witness processes for TestTeardownJoint${history}Fixture$" "$tmp/result"
  grep -q "paired custody checks used 225 witness processes for TestTeardownJoint${history}Fixture$" "$tmp/result"
done
grep -Eq '^[[:space:]]+--- PASS: TestTeardownJointPairedInventory/challenge_purpose [(]' "$tmp/result"
grep -q '^--- PASS: TestTeardownJointPairedInventory (' "$tmp/result"
grep -q 'fresh service identity plan verified after prior selector refusal$' "$tmp/result"
grep -q 'both qualified plans refused after administrator demotion$' "$tmp/result"
grep -q 'two service issuers and twelve fresh custody processes completed$' "$tmp/result"
grep -q 'service plan verified again after fixture administrator restoration$' "$tmp/result"
grep -q 'different DATA identity refused before fresh plan challenge$' "$tmp/result"
grep -q 'three additional history walks completed for the independent service plan review$' "$tmp/result"
grep -q 'initial DATA identity receipt and decision substitutions refused before authority$' "$tmp/result"
grep -q 'another installation refused before authority$' "$tmp/result"
grep -q 'same DATA with changed installation intent or completion refused before authority$' "$tmp/result"
grep -q 'reopened challenge and execution key substitutions refused before authority$' "$tmp/result"
grep -q 'wrong receipt and changed decision bytes refused before authority$' "$tmp/result"
grep -q 'paired pre-apply refused a rehashed prior plan, wrong hash, confirmation, check and resume before authority$' "$tmp/result"
grep -q "qualified pre-apply check repeated the retained review under the caller's DATA lock$" "$tmp/result"
grep -q 'issuer refused unqualified or unknown purpose and a same-nonce review signature$' "$tmp/result"
grep -q 'verified supervisor approval across separate review and pre-apply issuer restarts$' "$tmp/result"
grep -q 'matched nine canonical history requests and two purpose-bound service requests$' "$tmp/result"
grep -q 'fresh pre-apply issuer completed six custody processes and ten witness comparisons$' "$tmp/result"
grep -q 'pre-apply issuer refused either disabled administrator before request and during signing$' "$tmp/result"
grep -q 'pre-apply issuer refused plan signatures, replay and loss of either administrator during signing$' "$tmp/result"
grep -q 'retained review refused busy DATA before authority and preserved the competing lock$' "$tmp/result"
grep -q 'retained review refused after authority outage$' "$tmp/result"
grep -q 'ordinary comparison refused late record pin and replacement DATA lock before authority$' "$tmp/result"
grep -q 'eleven service UID mutual TLS exchanges preserved the installed identity under DATA$' "$tmp/result"
grep -q 'original pre-apply DATA descriptor held through issuer exchange and final host observations$' "$tmp/result"
grep -q 'retained review reacquired DATA independently after record creation and released it after every attempt$' "$tmp/result"
grep -q '^--- PASS: TestTeardownQualifiedClient (' "$tmp/result"
for name in overlapping_anchor older_selection_with_newer_acceptance; do
  grep -Eq "^[[:space:]]+--- PASS: TestTeardownQualifiedClient/$name [(]" "$tmp/result"
done
grep -q 'resumed client bound the original qualification provenance$' "$tmp/result"
grep -q 'heartbeat change withheld the signed response until a fresh sequence review$' "$tmp/result"
grep -q 'enrolled client reopened with the matching receipt and no redelivery$' "$tmp/result"
grep -q '^--- PASS: TestTeardownJointWarmInventory (' "$tmp/result"
grep -q '^--- PASS: TestTeardownJointMixedAssignmentInventory (' "$tmp/result"
grep -q 'mixed assignment pre-apply verified three fresh responses and refused second administrator demotion under caller-held DATA$' "$tmp/result"
grep -q '^--- PASS: TestTeardownJointFourOwnerInventory (' "$tmp/result"
grep -q '^--- PASS: TestTeardownJointEnrolledOrdinaryHandoff (' "$tmp/result"
grep -q '^--- PASS: TestTeardownJointEnrolledPairedHandoff (' "$tmp/result"
grep -q '^--- PASS: TestTeardownJointEnrolledOrdinaryRetained (' "$tmp/result"
grep -q '^--- PASS: TestTeardownJointEnrolledPairedRetained (' "$tmp/result"
for mode in Mixed Ordinary; do
  grep -Fq -- "--- PASS: TestTeardown${mode}InventoryNodeReview (" "$tmp/result"
done
for paired in true false; do
  grep -Fq -- "locked fixture receipt matched enrolled disclosure (paired=$paired)" "$tmp/result"
  grep -Fq -- "historical disclosure verified before directory drift and rejected after drift (paired=$paired)" "$tmp/result"
done
