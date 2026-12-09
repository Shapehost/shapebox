#!/usr/bin/env bash
# OPS-36: containerised drill of docs/runbooks/node-ca-replacement.md.
#
# Runs inside ONE disposable golang:1.27.3 container (the lab runner,
# labci-run.sh with LABCI_PG=1), against the runner's own throwaway PostgreSQL
# 16. It builds control-plane, shapebox, node-agent and control-plane-recovery
# from this checkout, starts a real control plane over TLS on 127.0.0.1, and
# enrolls real node-agent processes (heartbeat/rotation identity only: no
# helper, no runtime, no systemd, no VMs). Then it walks the runbook's steps
# that this environment can carry and prints one STEP/CHECK line per result.
#
#   labci-run.sh ops36-drill 'bash scripts/lab/ops36_node_ca_drill.sh'
#
# Never run it against an installed control plane: it creates its own CAs,
# keys, tickets and database rows, and assumes the database is disposable.
# AGENTS_CLOUD_TEST_DATABASE_URL must name that disposable database.
# OPS36_OVERLAP_WAIT (seconds, default 330) is how long the drop-off check
# waits after a forced rotation; OPS36_SKIP_CLIFF=1 skips the cliff phase.
# The last phase drills the rolling rotation of OPS-05 K2b cutover and K3 on
# the surviving node (node-local trust-stage, cut-over with an exclusion,
# swapped restart, rotation, retire, demote).
# OPS36_DIR (default /tmp/ops36-drill) and OPS36_RESTORED_DB (default
# ops36_restored) let ops36_node_ca_drill_mutants.sh run it more than once.
set -uo pipefail
umask 077

DSN=${AGENTS_CLOUD_TEST_DATABASE_URL:?disposable database required}
SRC=$(cd "$(dirname "$0")/../.." && pwd)
D=${OPS36_DIR:-/tmp/ops36-drill}
TDB=${OPS36_RESTORED_DB:-ops36_restored}
[ ! -e "$D" ] || { echo "drill directory exists" >&2; exit 2; }
mkdir -m 700 -p "$D"/{bin,out,etc,tls,admin,tickets,nodes,backups,custody,archive}
B=$D/bin O=$D/out CONFIG=$D/etc/control-plane.json
ORIGIN=https://127.0.0.1:18443 METRICS=http://127.0.0.1:19090/metrics
DIFFS=0 COUNT=0 DONE=0

ts() { date -u +%FT%T.%3NZ; }
note() { echo "NOTE $(ts) $*"; }
# step ID ok|fail DESCRIPTION -- COMMAND...: run COMMAND, keep its output, and
# compare its exit status with the expectation.
step() {
  local id=$1 expect=$2 desc=$3; shift 4
  local t0 t1 rc verdict
  t0=$(ts); "$@" >"$O/$id.out" 2>&1; rc=$?; t1=$(ts); COUNT=$((COUNT + 1))
  if { [ "$expect" = ok ] && [ $rc -eq 0 ]; } || { [ "$expect" = fail ] && [ $rc -ne 0 ]; }; then verdict=PASS; else verdict=DIFF; DIFFS=$((DIFFS + 1)); fi
  echo "STEP $id $verdict rc=$rc expect=$expect start=$t0 end=$t1 :: $desc"
  { head -c 1500 "$O/$id.out"; echo; } | sed '/^$/d; s/^/    | /'
  return $rc
}
# check ID DESCRIPTION EXPECTED ACTUAL
check() {
  local verdict=PASS; COUNT=$((COUNT + 1))
  [ "$3" = "$4" ] || { verdict=DIFF; DIFFS=$((DIFFS + 1)); }
  echo "CHECK $1 $verdict $(ts) :: $2 :: expected=[$3] actual=[$4]"
}
# contains ID DESCRIPTION FILE PATTERN
contains() {
  COUNT=$((COUNT + 1))
  if grep -q -- "$4" "$3"; then echo "CHECK $1 PASS $(ts) :: $2 :: found [$4]"; else DIFFS=$((DIFFS + 1)); echo "CHECK $1 DIFF $(ts) :: $2 :: missing [$4] in $(basename "$3")"; fi
}
# refusal ID TEXT: the refused step ID printed TEXT (not just any failure)
refusal() { contains "$1-text" "refusal text of $1" "$O/$1.out" "$2"; }
sqlq() { "$B/drill-tool" sql "$DSN" "$1"; }
metric() { curl -s "$METRICS" | awk -v m="$1" '$1 == m {print $2}'; }
nodeca_prefix() { curl -s "$METRICS" | sed -n 's/^agents_cloud_authority_key_info{authority="node_ca",sha256_prefix="\([0-9a-f]*\)"} 1$/\1/p'; }
CPPID=
start_cp() { # NAME: start with $CONFIG and wait until the metrics listener answers
  "$B/control-plane" --config "$CONFIG" >"$O/cp-$1.log" 2>&1 &
  CPPID=$!
  for _ in $(seq 120); do
    curl -sf "$METRICS" >/dev/null && return 0
    kill -0 "$CPPID" 2>/dev/null || { wait "$CPPID"; return 1; }
    sleep 0.5
  done
  return 1
}
stop_cp() { [ -n "$CPPID" ] && kill -TERM "$CPPID" 2>/dev/null && wait "$CPPID" 2>/dev/null; CPPID=; }
# refused_cp NAME CONFIGFILE: the control plane must exit non-zero within 20 s
refused_cp() { timeout 20 "$B/control-plane" --config "$2"; local rc=$?; [ $rc -eq 124 ] && echo "control plane kept running (started)"; [ $rc -ne 124 ] && [ $rc -ne 0 ]; }
# starts_cp FILE: the control plane must still run after 15 s (timeout's 124)
starts_cp() { timeout 15 "$B/control-plane" --config "$1"; local rc=$?; echo "exit $rc"; [ $rc -eq 124 ]; }
vm() { "$B/shapebox" user "$@" --origin "$ORIGIN" --ca-file "$D/tls/server-ca.pem" --state-dir "$D/admin"; }
cfg() { # FILE ACTIVE_DIR [VERIFY_ONLY...]
  local file=$1 active=$2; shift 2
  local verify="" sep=""
  for v in "$@"; do verify="$verify$sep\"$v\""; sep=","; done
  {
    printf '{"listen":"127.0.0.1:18443","external_origin":"%s","database_url_file":"%s","tls_cert_file":"%s","tls_key_file":"%s","dev_loopback":false,' "$ORIGIN" "$D/etc/db-url" "$D/tls/tls.crt" "$D/tls/tls.key"
    printf '"node_ca_cert_file":"%s/ca.pem","node_ca_key_file":"%s/ca-key.pem","execution_signing_key_file":"%s",' "$active" "$active" "$D/etc/exec.key"
    [ -n "$verify" ] && printf '"node_ca_verify_cert_files":[%s],' "$verify"
    printf '"metrics":{"listen":"127.0.0.1:19090"}}\n'
  } >"$file"
}
declare -A NODEID NODEPID
ticket() { # NAME REQUEST: issue a ticket into $D/tickets/NAME, print reserved_node_id
  vm enrollment-ticket --pool drill --request "$2" --ttl-seconds 600 --output "$D/tickets/$1" >"$O/ticket-$1.json" 2>&1 || return 1
  "$B/drill-tool" jget "$O/ticket-$1.json" reserved_node_id
}
node_cfg() { # NAME CA_PEM EXPECTED_ID: write node config (state dir $D/nodes/NAME/state)
  local n=$D/nodes/$1
  mkdir -p -m 700 "$n"
  cp "$2" "$n/node-ca.pem"
  cp "$D/tls/server-ca.pem" "$n/server-ca.pem"
  printf '{"expected_node_id":"%s","server_url":"%s","server_ca_file":"%s/server-ca.pem","node_ca_file":"%s/node-ca.pem","ticket_file":"%s","state_directory":"%s/state"}\n' "$3" "$ORIGIN" "$n" "$n" "$D/tickets/$1" "$n" >"$n/node.json"
  chmod 600 "$n/node.json" "$n/node-ca.pem"
}
agent() { "$B/node-agent" "$1" --config "$D/nodes/$2/node.json"; }
start_agent() { "$B/node-agent" run --config "$D/nodes/$1/node.json" >>"$O/agent-$1.log" 2>&1 & NODEPID[$1]=$!; }
stop_agent() { kill -TERM "${NODEPID[$1]}" 2>/dev/null; wait "${NODEPID[$1]}" 2>/dev/null; NODEPID[$1]=; }
heartbeat_after() { # NODE_ID ISO: 1 when the node heartbeated after ISO
  sqlq "SELECT (last_heartbeat_at > '$2'::timestamptz)::int FROM nodes WHERE id='$1'"
}
wait_heartbeat() { # NODE_ID ISO
  for _ in $(seq 90); do [ "$(heartbeat_after "$1" "$2")" = 1 ] && return 0; sleep 1; done; return 1
}
WINDOW_SQL="SELECT c.node_id, c.status FROM node_certificates c JOIN nodes n ON n.id = c.node_id WHERE n.revoked_at IS NULL AND c.issuer_sha256 IS DISTINCT FROM decode('%s', 'hex') AND c.not_after > now() AND (c.status = 'active' OR (c.status = 'overlap' AND c.overlap_until > now())) ORDER BY 1, 2"

cleanup() {
  stop_cp
  for n in "${!NODEPID[@]}"; do [ -n "${NODEPID[$n]}" ] && kill -TERM "${NODEPID[$n]}" 2>/dev/null; done
  wait 2>/dev/null
  # A run that stopped early (build failure, a shell error) or skipped a
  # phase must not read as a clean drill: complete=no exits non-zero.
  echo "RESULT diffs=$DIFFS checks=$COUNT complete=$([ "$DONE" = 1 ] && echo yes || echo no) cliff=$([ "${OPS36_SKIP_CLIFF:-0}" = 1 ] && echo skipped || echo drilled)"
  [ "$DONE" = 1 ] && [ "$DIFFS" = 0 ] && exit 0
  exit 1
}
trap cleanup EXIT

#### P0 environment ##########################################################
note "drill at $(cd "$SRC" && git rev-parse HEAD 2>/dev/null || echo 'tar checkout (no .git)'); $(go version)"
note "PostgreSQL client tools (backup, restore): apt, then pgdg for major 16"
( export DEBIAN_FRONTEND=noninteractive
  timeout 300 apt-get update -qq && timeout 300 apt-get install -y -qq --no-install-recommends postgresql-common postgresql-client openssl ca-certificates gnupg >/dev/null &&
  timeout 300 /usr/share/postgresql-common/pgdg/apt.postgresql.org.sh -y >/dev/null 2>&1 &&
  timeout 300 apt-get install -y -qq --no-install-recommends postgresql-client-16 >/dev/null ) >"$O/apt.out" 2>&1
note "apt exit $? ($(tail -c 300 "$O/apt.out" | tr '\n' ' '))"
PGBIN=
[ -x /usr/lib/postgresql/16/bin/pg_dump ] && PGBIN=/usr/lib/postgresql/16/bin
[ -z "$PGBIN" ] && PGBIN=$(ls -d /usr/lib/postgresql/*/bin 2>/dev/null | sort -V | tail -1)
note "postgres-bin=${PGBIN:-none} openssl=$(command -v openssl || echo none)"
# Without these the B0/B1/B2, §7 and openssl steps would be skipped silently.
check p0-tools "PostgreSQL 16 client tools and openssl are present" "/usr/lib/postgresql/16/bin yes yes" "${PGBIN:-none} $([ -x "$PGBIN/psql" ] && echo yes || echo no) $(command -v openssl >/dev/null && echo yes || echo no)"
(cd "$SRC" && export CGO_ENABLED=0 GOTOOLCHAIN=local &&
  go build -trimpath -o "$B/control-plane" ./cmd/control-plane &&
  go build -trimpath -o "$B/shapebox" ./cmd/shapebox &&
  go build -trimpath -o "$B/node-agent" ./cmd/node-agent &&
  go build -trimpath -o "$B/control-plane-recovery" ./cmd/control-plane-recovery &&
  go build -trimpath -o "$B/drill-tool" scripts/lab/ops36_node_ca_drill_tool.go) || { echo "build failed"; exit 1; }
"$B/drill-tool" tls "$D/tls"
printf '%s\n' "$DSN" >"$D/etc/db-url"; chmod 600 "$D/etc/db-url"
step p0-exec-key ok "execution key (shapebox execution-key-init)" -- "$B/shapebox" execution-key-init --key-file "$D/etc/exec.key"
# The product's node-ca-init makes CAs of whole years (three by default since
# OPS-05 K3; --validity-years 1 to 3). The drill's "old" CA is
# the same shape with a 3-hour lifetime, so the alert path is visible.
"$B/drill-tool" ca 180 "$D/old-ca"
"$B/drill-tool" ca 62 "$D/cliff-ca"
read -r OLD_PEM OLD_DER OLD_NOTAFTER < <("$B/drill-tool" hash "$D/old-ca/ca.pem")
note "old CA pem=$OLD_PEM der=$OLD_DER not_after=$OLD_NOTAFTER"
cfg "$CONFIG" "$D/old-ca"
step p0-bootstrap ok "shapebox bootstrap (applies migrations)" -- "$B/shapebox" bootstrap --config "$CONFIG" --token-file "$D/admin-bootstrap-token" --ttl 15m
PW=$(od -An -N18 -tx1 /dev/urandom | tr -d ' \n')
printf '%s\n' "$PW" >"$D/admin-password"
printf '{"token":"%s","email":"ops36-admin@example.test","password":"%s","project":"ops36"}' "$(tr -d '\n' <"$D/admin-bootstrap-token")" "$PW" >"$D/admin-bootstrap.json"
unset PW

#### §1 the cliff (a CA with 62 minutes left can issue for about 2 minutes) ###
if [ "${OPS36_SKIP_CLIFF:-0}" != 1 ]; then
  cfg "$D/etc/cliff.json" "$D/cliff-ca"; cp "$D/etc/cliff.json" "$CONFIG"
  step s1-cliff-start ok "control plane starts with a CA 62 min from expiry" -- start_cp cliff
  contains s1-cliff-warning "startup warns about the CA" "$O/cp-cliff.log" "Warning: node CA .* expires in 0 days"
  check s1-cliff-can-issue-before "can_issue gauge before the cliff" 1 "$(metric agents_cloud_node_ca_can_issue_node_certificate)"
  # Admin session while the CP is up (it is reused for the whole drill).
  step p0-admin-redeem ok "redeem the bootstrap (POST /v1/bootstrap)" -- curl -sf --cacert "$D/tls/server-ca.pem" -H "Origin: $ORIGIN" -H 'Content-Type: application/json' --data-binary @"$D/admin-bootstrap.json" -o /dev/null "$ORIGIN/v1/bootstrap"
  step p0-admin-login ok "shapebox user login" -- "$B/shapebox" user login --origin "$ORIGIN" --ca-file "$D/tls/server-ca.pem" --state-dir "$D/admin" --email ops36-admin@example.test --password-stdin <"$D/admin-password"
  for _ in $(seq 240); do [ "$(metric agents_cloud_node_ca_can_issue_node_certificate)" = 0 ] && break; sleep 1; done
  check s1-cliff-can-issue-after "can_issue gauge at NotAfter - 1h" 0 "$(metric agents_cloud_node_ca_can_issue_node_certificate)"
  note "remaining_seconds at the cliff: $(metric agents_cloud_node_ca_remaining_seconds)"
  CLIFF_ID=$(ticket cliff ops36-cliff)
  node_cfg cliff "$D/cliff-ca/ca.pem" "$CLIFF_ID"
  step s1-cliff-enroll fail "enrollment past the cliff is refused" -- agent enroll cliff
  refusal s1-cliff-enroll "control-plane request failed"
  step s1-cliff-ticket-cancel ok "cancel the cliff ticket" -- vm enrollment-ticket-cancel --ticket "$("$B/drill-tool" jget "$O/ticket-cliff.json" id)" --reason withdrawn
  stop_cp
  step s1-cliff-restart ok "the control plane still starts past the cliff" -- start_cp cliff2
  contains s1-cliff-restart-warning "startup says it cannot cover a node certificate" "$O/cp-cliff2.log" "cannot cover a node certificate"
  stop_cp
fi

#### main installation on the old CA #########################################
cfg "$CONFIG" "$D/old-ca"
step p0-start-old ok "control plane on the old CA" -- start_cp old
if [ "${OPS36_SKIP_CLIFF:-0}" = 1 ]; then
  step p0-admin-redeem ok "redeem the bootstrap" -- curl -sf --cacert "$D/tls/server-ca.pem" -H "Origin: $ORIGIN" -H 'Content-Type: application/json' --data-binary @"$D/admin-bootstrap.json" -o /dev/null "$ORIGIN/v1/bootstrap"
  step p0-admin-login ok "shapebox user login" -- "$B/shapebox" user login --origin "$ORIGIN" --ca-file "$D/tls/server-ca.pem" --state-dir "$D/admin" --email ops36-admin@example.test --password-stdin <"$D/admin-password"
fi
check s1-prefix-old "authority_key_info names the old CA (PEM-file hash prefix)" "${OLD_PEM:0:12}" "$(nodeca_prefix)"
contains s1-warning-old "startup warning for a CA under 60 days" "$O/cp-old.log" "Warning: node CA ${OLD_PEM:0:12} expires in 0 days"
if command -v openssl >/dev/null; then
  step s1-openssl-enddate ok "§1 openssl -enddate on OLD_CA" -- openssl x509 -noout -enddate -in "$D/old-ca/ca.pem"
fi
for n in A B C; do
  NODEID[$n]=$(ticket "$n" "ops36-node-$n")
  node_cfg "$n" "$D/old-ca/ca.pem" "${NODEID[$n]}"
  step "p0-enroll-$n" ok "node $n enrolls under the old CA" -- agent enroll "$n"
  T0=$(ts); start_agent "$n"
  step "p0-heartbeat-$n" ok "node $n heartbeats (run)" -- wait_heartbeat "${NODEID[$n]}" "$T0"
done
note "nodes A=${NODEID[A]} B=${NODEID[B]} C=${NODEID[C]}"

#### §2.2 freeze: cancel an unredeemed ticket ##################################
FREEZE_ID=$(ticket freeze ops36-freeze)
node_cfg freeze "$D/old-ca/ca.pem" "$FREEZE_ID"
step s22-cancel ok "§2.2 enrollment-ticket-cancel" -- vm enrollment-ticket-cancel --ticket "$("$B/drill-tool" jget "$O/ticket-freeze.json" id)" --reason withdrawn
step s22-redeem-cancelled fail "§2.2 a cancelled ticket cannot enroll" -- agent enroll freeze
refusal s22-redeem-cancelled "control-plane request failed"

#### §2.3 B0 ###################################################################
if [ -n "$PGBIN" ]; then
  step s23-wrapping-key ok "generate-wrapping-key" -- "$B/control-plane-recovery" generate-wrapping-key --output "$D/custody/wrap.key"
  step s23-export-keys-0 ok "export-keys (bundle 0, old CA)" -- "$B/control-plane-recovery" export-keys --config "$CONFIG" --wrapping-key "$D/custody/wrap.key" --output "$D/custody/bundle-0"
  step s23-backup-b0 ok "§2.3 manual backup B0" -- "$B/control-plane-recovery" backup --config "$CONFIG" --output "$D/backups/B0" --postgres-bin "$PGBIN"
  step s23-verify-b0 ok "§2.3 verify-key-bundle B0 bundle-0" -- "$B/control-plane-recovery" verify-key-bundle --backup "$D/backups/B0" --keys "$D/custody/bundle-0" --wrapping-key "$D/custody/wrap.key"
  check s23-b0-names-old "B0 manifest keys.node_ca_cert_sha256 is the old CA's DER hash" "$OLD_DER" "$("$B/drill-tool" jget "$D/backups/B0/manifest.json" keys.node_ca_cert_sha256)"
fi
cp -p "$CONFIG" "$CONFIG.pre-ops36"

#### §2.4 new CA ###############################################################
step s24-node-ca-init ok "§2.4 shapebox node-ca-init --directory NEW_DIR" -- "$B/shapebox" node-ca-init --directory "$D/new-ca"
step s24-node-ca-init-exists fail "node-ca-init refuses an existing directory" -- "$B/shapebox" node-ca-init --directory "$D/new-ca"
refusal s24-node-ca-init-exists "issuer directory must not already exist"
read -r NEW_PEM NEW_DER NEW_NOTAFTER < <("$B/drill-tool" hash "$D/new-ca/ca.pem")
note "new CA pem=$NEW_PEM der=$NEW_DER not_after=$NEW_NOTAFTER; modes $(stat -c '%a %n' "$D/new-ca" "$D/new-ca"/* | tr '\n' ' ')"
check s24-sha256sum "sha256sum NEW_DIR/ca.pem is the PEM-file hash" "$NEW_PEM" "$(sha256sum "$D/new-ca/ca.pem" | cut -d' ' -f1)"
if command -v openssl >/dev/null; then
  check s24-openssl-der "openssl x509 -outform DER | sha256sum is the DER hash" "$NEW_DER" "$(openssl x509 -in "$D/new-ca/ca.pem" -outform DER | sha256sum | cut -d' ' -f1)"
fi

#### §2.5 prepared configuration ###############################################
cfg "$CONFIG.ops36" "$D/new-ca" "$D/old-ca/ca.pem"

#### §3 node A: drain, cordon, plan, revoke ####################################
step s31-plan-first ok "§3.1 read the plan first: maintenance_mode" -- vm node-maintenance-plan --node "${NODEID[A]}"
note "plan A before §3.1: $(grep -o '"maintenance_mode":"[a-z]*"' "$O/s31-plan-first.out")"
# A node with no capacity row (never qualified, as every drill node) reports
# "cordoned" and every transition answers conflict (node_maintenance_mode.go).
step s31-drain fail "§3.1 active->draining on a node without a capacity row: conflict" -- vm node-maintenance-set --node "${NODEID[A]}" --from active --to draining
refusal s31-drain "API request rejected: conflict"
step s31-plan ok "§3.1 node-maintenance-plan" -- vm node-maintenance-plan --node "${NODEID[A]}"
step s33-cordon fail "§3.3 draining->cordoned on a node without a capacity row: conflict" -- vm node-maintenance-set --node "${NODEID[A]}" --from draining --to cordoned
refusal s33-cordon "API request rejected: conflict"
step s33-plan ok "§3.3 node-maintenance-plan (empty node)" -- vm node-maintenance-plan --node "${NODEID[A]}"
for f in machines runtime_drained retained_disks maintenance_mode; do note "plan A $f: $(grep -o "\"$f\":[^,}]*" "$O/s33-plan.out" | head -1)"; done
step s34-revoke-confirm-mismatch fail "§3.4 node-revoke refuses a wrong --confirm" -- vm node-revoke --node "${NODEID[A]}" --confirm "${NODEID[B]}"
refusal s34-revoke-confirm-mismatch "--confirm with the same ID"
step s34-revoke ok "§3.4 node-revoke" -- vm node-revoke --node "${NODEID[A]}" --confirm "${NODEID[A]}"
for _ in $(seq 120); do kill -0 "${NODEPID[A]}" 2>/dev/null || break; sleep 1; done
wait "${NODEPID[A]}"; RC_A=$?; NODEPID[A]=
check s34-agent-exit "node A's run exits with the revocation status (77)" 77 "$RC_A"
contains s34-agent-message "node A logs the revocation line" "$O/agent-A.log" "node revoked by control plane; stopping"
check s34-marker "DATA/service-agent/revoked.json exists (drill: state/revoked.json)" yes "$([ -f "$D/nodes/A/state/revoked.json" ] && echo yes || echo no)"

#### §4 the switch ##############################################################
SQL=$(printf "$WINDOW_SQL" "$NEW_DER")
step s4-window-before ok "§4 step 3 query before the switch (B, C listed)" -- sqlq "$SQL"
stop_cp
cp -p "$CONFIG.ops36" "$CONFIG"
SWITCH=$(ts)
step s4-start-new ok "§4 step 1 restart on the new CA with the old CA verify-only" -- start_cp new
check s4-prefix-new "§4 step 2 authority_key_info names the new CA" "${NEW_PEM:0:12}" "$(nodeca_prefix)"
check s4-can-issue "§4 step 2 can_issue" 1 "$(metric agents_cloud_node_ca_can_issue_node_certificate)"
REM=$(metric agents_cloud_node_ca_remaining_seconds)
check s4-remaining "§4 step 2 remaining_seconds is about three years, the node-ca-init default (> 1094 days; value $REM)" yes "$(awk -v r="${REM:-0}" 'BEGIN{print (r+0 > 94521600) ? "yes" : "no"}')"
check s4-no-warning "§4 step 2 no 'Warning: node CA' line" 0 "$(grep -c 'Warning: node CA' "$O/cp-new.log")"
step s4-window-after ok "§4 step 3 query after the switch" -- sqlq "$SQL"
step s4-heartbeat-B "ok" "node B (old CA) still heartbeats after the switch (verify-only CA)" -- wait_heartbeat "${NODEID[B]}" "$SWITCH"
step s4-heartbeat-C "ok" "node C (old CA) still heartbeats after the switch" -- wait_heartbeat "${NODEID[C]}" "$SWITCH"

# Window, node B: force the rotation the agent would make 15 min before its
# certificate expires, then deliver the revocation inside the overlap.
stop_agent B
step s4-rotate-B fail "node B rotation returns the new CA: issuer pin mismatch" -- agent rotate B
contains s4-rotate-B-msg "rotation refusal text" "$O/s4-rotate-B.out" "issuer pin mismatch"
step s4-overlap-B ok "node B still authenticates inside the overlap (one-shot heartbeat)" -- agent heartbeat B
step s4-window-overlap ok "§4 step 3 query with B and C in overlap" -- sqlq "$SQL"
step s4-revoke-B ok "revoke node B inside the window" -- vm node-revoke --node "${NODEID[B]}" --confirm "${NODEID[B]}"
step s4-revoked-B fail "node B receives the typed revocation inside the window" -- agent heartbeat B
contains s4-revoked-B-msg "node B is told it is revoked" "$O/s4-revoked-B.out" "revoked"
check s4-marker-B "node B wrote its revocation marker" yes "$([ -f "$D/nodes/B/state/revoked.json" ] && echo yes || echo no)"

# Window, node C: force the rotation, then wait past the five-minute overlap.
stop_agent C
ROT_C=$(ts)
step s4-rotate-C fail "node C rotation: issuer pin mismatch" -- agent rotate C
step s4-overlap-C ok "node C inside the overlap" -- agent heartbeat C
note "node C rotated at $ROT_C; certificates: $(sqlq "SELECT status, overlap_until, not_after FROM node_certificates WHERE node_id='${NODEID[C]}' ORDER BY not_after" | tr '\n' ';')"

#### refused configurations and rollback (during C's overlap) ###################
stop_cp
cfg "$D/etc/same.json" "$D/new-ca" "$D/new-ca/ca.pem"
step s4-refuse-same ok "refused: verify-only CA equal to the active CA" -- refused_cp same "$D/etc/same.json"
refusal s4-refuse-same "control plane failed: invalid configuration"
cfg "$D/etc/two.json" "$D/new-ca" "$D/old-ca/ca.pem" "$D/cliff-ca/ca.pem"
step s4-refuse-two ok "refused: two verify-only entries" -- refused_cp two "$D/etc/two.json"
refusal s4-refuse-two "control plane failed: invalid configuration"
cfg "$D/etc/no-verify.json" "$D/new-ca"
cp "$D/etc/no-verify.json" "$CONFIG"
step s4-start-no-verify ok "switch without a verify-only CA (§9 variant) starts" -- start_cp no-verify
step s4-no-verify-C fail "§9: without the verify-only CA an old-CA node fails at once" -- agent heartbeat C
refusal s4-no-verify-C "control-plane request failed"
stop_cp
cp -p "$CONFIG.pre-ops36" "$CONFIG"
step s8-rollback-pre ok "§8 rollback before any new-CA node: CONFIG.pre-ops36 starts" -- start_cp rollback1
check s8-rollback-prefix "rollback loads the old CA again" "${OLD_PEM:0:12}" "$(nodeca_prefix)"
stop_cp
cp -p "$CONFIG.ops36" "$CONFIG"
step s4-restart-new ok "back on the new CA" -- start_cp new2

#### B1 ##########################################################################
if [ -n "$PGBIN" ]; then
  step s4-export-keys-1 ok "§4 step 4 export-keys (bundle 1, new CA)" -- "$B/control-plane-recovery" export-keys --config "$CONFIG" --wrapping-key "$D/custody/wrap.key" --output "$D/custody/bundle-1"
  step s4-backup-b1 ok "§4 step 4 backup B1" -- "$B/control-plane-recovery" backup --config "$CONFIG" --output "$D/backups/B1" --postgres-bin "$PGBIN"
  step s4-verify-b1 ok "§4 step 4 verify-key-bundle B1 bundle-1" -- "$B/control-plane-recovery" verify-key-bundle --backup "$D/backups/B1" --keys "$D/custody/bundle-1" --wrapping-key "$D/custody/wrap.key"
  step s4-verify-b1-old fail "the old bundle does not match B1" -- "$B/control-plane-recovery" verify-key-bundle --backup "$D/backups/B1" --keys "$D/custody/bundle-0" --wrapping-key "$D/custody/wrap.key"
  refusal s4-verify-b1-old "key bundle does not contain the keys recorded by the backup"
  check s4-b1-names-new "B1 manifest names the new CA" "$NEW_DER" "$("$B/drill-tool" jget "$D/backups/B1/manifest.json" keys.node_ca_cert_sha256)"
fi

#### §5 host A comes back ###########################################################
NEWA=$(ticket A2 ops36-node-A2)
# Negative: the old state directory kept, with the new CA in the configuration.
node_cfg A2 "$D/new-ca/ca.pem" "$NEWA"
sed -i "s#$D/nodes/A2/state#$D/nodes/A/state#" "$D/nodes/A2/node.json"
step s51-old-state fail "§5.1 a kept state directory is refused (new CA pin vs identity.json)" -- agent enroll A2
refusal s51-old-state "node state trust mismatch"
mkdir -m 700 "$D/nodes/A-partial"; mv "$D/nodes/A/state/identity.json" "$D/nodes/A-partial/"
step s51-kept-marker fail "§5.1 a kept revoked.json alone is refused" -- agent enroll A2
refusal s51-kept-marker "revocation marker names node"
mv "$D/nodes/A-partial/identity.json" "$D/nodes/A/state/"
mv "$D/nodes/A/state" "$D/archive/A-state"
node_cfg A2 "$D/new-ca/ca.pem" "$NEWA"
check s53-pin "§5.3 the node's CA file is the new ca.pem" "$NEW_PEM" "$(sha256sum "$D/nodes/A2/node-ca.pem" | cut -d' ' -f1)"
step s53-enroll ok "§5.3 host A re-enrolls under the new CA" -- agent enroll A2
check s54-identity-pin "§5.4 identity.json node_ca_sha256 = sha256sum NEW ca.pem" "$NEW_PEM" "$("$B/drill-tool" jget "$D/nodes/A2/state/identity.json" node_ca_sha256)"
check s54-issuer "§5.4 node_certificates.issuer_sha256 = new DER hash" "$NEW_DER" "$(sqlq "SELECT encode(issuer_sha256,'hex') FROM node_certificates WHERE node_id='$NEWA' AND status='active'")"
step s54-rotate ok "§5.4 the re-enrolled node rotates under the new CA" -- agent rotate A2
T0=$(ts); start_agent A2
step s54-heartbeat ok "§5.4 the re-enrolled node heartbeats" -- wait_heartbeat "$NEWA" "$T0"
step s54-nodes ok "§5.4 shapebox user nodes" -- vm nodes
# Negative: a plan that still carries the old CA after the switch.
WRONG=$(ticket D ops36-node-D)
node_cfg D "$D/old-ca/ca.pem" "$WRONG"
step s53-wrong-ca fail "§5.3 negative: old CA pin after the switch" -- agent enroll D
contains s53-wrong-ca-msg "refusal text" "$O/s53-wrong-ca.out" "node issuer pin mismatch"
note "after the refused enrollment: node row $(sqlq "SELECT n.id, n.revoked_at IS NOT NULL, count(c.*) FROM nodes n LEFT JOIN node_certificates c ON c.node_id=n.id WHERE n.id='$WRONG' GROUP BY 1,2" | tr '\t' ' ')"
step s53-wrong-ca-retry fail "the same ticket cannot be used again with the right CA (state keeps the old pin)" -- agent enroll D
refusal s53-wrong-ca-retry "node issuer pin mismatch"
step s53-wrong-ca-revoke ok "the wrongly enrolled reservation is revoked" -- vm node-revoke --node "$WRONG" --confirm "$WRONG"

#### §8 rollback after the switch with one new-CA node ##############################
stop_cp
cp -p "$CONFIG.pre-ops36" "$CONFIG"
step s8-rollback ok "§8 rollback to CONFIG.pre-ops36 with a new-CA node enrolled" -- start_cp rollback2
stop_agent A2
step s8-rollback-A2 fail "§8 the new-CA node after the rollback" -- agent heartbeat A2
refusal s8-rollback-A2 "control-plane request failed"
note "§8 new-CA node error: $(tail -c 300 "$O/s8-rollback-A2.out" | tr '\n' ' ')"
stop_cp
cp -p "$CONFIG.ops36" "$CONFIG"
step s8-forward ok "forward again on the new CA" -- start_cp new3
step s8-A2-back ok "the new-CA node works again" -- agent heartbeat A2

#### node C drop-off ------------------------------------------------------------
WAIT=${OPS36_OVERLAP_WAIT:-330}
note "waiting until $WAIT s after node C's rotation for the overlap to end"
while [ $(( $(date +%s) - $(date -d "$ROT_C" +%s) )) -lt "$WAIT" ]; do sleep 5; done
step s4-dropoff-C fail "node C drops off after the five-minute overlap" -- agent heartbeat C
refusal s4-dropoff-C "control-plane request failed"
note "node C drop-off error: $(tail -c 300 "$O/s4-dropoff-C.out" | tr '\n' ' ')"
step s4-revoke-C ok "revoke node C after it dropped off" -- vm node-revoke --node "${NODEID[C]}" --confirm "${NODEID[C]}"
step s4-revoked-C fail "node C after its revocation" -- agent heartbeat C
refusal s4-revoked-C "node revoked by control plane"
note "node C after revocation: $(tail -c 300 "$O/s4-revoked-C.out" | tr '\n' ' '); marker: $([ -f "$D/nodes/C/state/revoked.json" ] && echo yes || echo no)"

#### §6 after the last host ##########################################################
step s6-window-empty ok "§6 step 1 the §4 query" -- sqlq "$SQL"
check s6-window-empty-rows "§6 step 1 lists nothing" 0 "$(wc -l <"$O/s6-window-empty.out" | tr -d ' ')"
if [ -n "$PGBIN" ]; then
  step s6-backup-b2 ok "§6 step 2 backup B2" -- "$B/control-plane-recovery" backup --config "$CONFIG" --output "$D/backups/B2" --postgres-bin "$PGBIN"
  step s6-verify-b2 ok "§6 step 2 verify-key-bundle B2 bundle-1" -- "$B/control-plane-recovery" verify-key-bundle --backup "$D/backups/B2" --keys "$D/custody/bundle-1" --wrapping-key "$D/custody/wrap.key"
fi
step s6-status ok "node-ca-rotation status" -- vm node-ca-rotation status
step s6-retire-loaded fail "§6 step 4 retire while the old CA is loaded" -- vm node-ca-rotation retire --ca-cert "$D/old-ca/ca.pem" --confirm "$OLD_DER"
contains s6-retire-loaded-msg "refusal names ca_still_loaded" "$O/s6-retire-loaded.out" "ca_still_loaded"
stop_cp
cfg "$D/etc/final.json" "$D/new-ca"; cp "$D/etc/final.json" "$CONFIG"
step s6-drop-verify ok "§6 step 3 restart without node_ca_verify_cert_files" -- start_cp final
step s6-retire ok "§6 step 4 retire the old CA" -- vm node-ca-rotation retire --ca-cert "$D/old-ca/ca.pem" --confirm "$OLD_DER"
step s6-retire-again ok "retire repeats safely" -- vm node-ca-rotation retire --ca-cert "$D/old-ca/ca.pem" --confirm "$OLD_DER"
stop_cp
step s8-after-retire-active ok "refused: §8 after retire, CONFIG.pre-ops36" -- refused_cp pre "$CONFIG.pre-ops36"
refusal s8-after-retire-active "names a retired node CA as the active CA"
step s8-after-retire-verify ok "refused: §8 after retire, the old CA as verify-only" -- refused_cp ops36 "$CONFIG.ops36"
refusal s8-after-retire-verify "names a retired node CA as verify-only"
step s6-final ok "final configuration starts" -- start_cp final2
step s6-A2-final ok "the re-enrolled node still works" -- agent heartbeat A2
stop_cp

#### §7 restored variant (fenced restore of B2, then a replacement on the target) #####
if [ -n "$PGBIN" ] && [ -x "$PGBIN/psql" ]; then
  T=$D/target; mkdir -m 700 -p "$T"/{keys,receipt,etc}
  read -r ENC COLL CTYPE < <(sqlq "SELECT pg_encoding_to_char(encoding), datcollate, datctype FROM pg_database WHERE datname=current_database()" | tr '\t' ' ')
  step s7-createdb ok "target database" -- "$PGBIN/psql" -X -q -v ON_ERROR_STOP=1 "$DSN" -c "CREATE DATABASE $TDB TEMPLATE template0 ENCODING '$ENC' LC_COLLATE '$COLL' LC_CTYPE '$CTYPE'"
  TDSN=$(printf '%s' "$DSN" | sed "s#/[^/?]*?#/$TDB?#")
  printf '%s\n' "$TDSN" >"$T/etc/db-url"; chmod 600 "$T/etc/db-url"
  tcfg() { # FILE ACTIVE_CERT ACTIVE_KEY [VERIFY]
    {
      printf '{"listen":"127.0.0.1:28443","external_origin":"https://127.0.0.1:28443","database_url_file":"%s","tls_cert_file":"%s","tls_key_file":"%s","dev_loopback":false,' "$T/etc/db-url" "$D/tls/tls.crt" "$D/tls/tls.key"
      printf '"node_ca_cert_file":"%s","node_ca_key_file":"%s","execution_signing_key_file":"%s",' "$2" "$3" "$T/keys/exec.key"
      [ -n "${4:-}" ] && printf '"node_ca_verify_cert_files":["%s"],' "$4"
      printf '"recovery_receipt_file":"%s","metrics":{"listen":"127.0.0.1:29090"}}\n' "$T/receipt/restore-receipt.json"
    } >"$1"
  }
  tcfg "$T/etc/target.json" "$T/keys/ca.pem" "$T/keys/ca-key.pem"
  step s7-restore ok "fenced restore of B2" -- "$B/control-plane-recovery" restore --backup "$D/backups/B2" --target-config "$T/etc/target.json" --postgres-bin "$PGBIN" --mode fenced --source-execution-key retained
  step s7-target-start ok "the restored target starts" -- starts_cp "$T/etc/target.json"
  step s7-node-ca-init ok "§7 new CA for the target" -- "$B/shapebox" node-ca-init --directory "$T/n2"
  tcfg "$T/etc/t-ops36.json" "$T/n2/ca.pem" "$T/n2/ca-key.pem" "$T/keys/ca.pem"
  step s7-switch ok "§7 switch with the receipt's CA verify-only starts" -- starts_cp "$T/etc/t-ops36.json"
  tcfg "$T/etc/t-drop.json" "$T/n2/ca.pem" "$T/n2/ca-key.pem"
  step s7-drop ok "refused: §7 the receipt's CA dropped" -- refused_cp tdrop "$T/etc/t-drop.json"
  refusal s7-drop "restored installation keys are missing"
  # The receipt's CA stays loaded (active), so only the source CA can refuse.
  tcfg "$T/etc/t-source.json" "$T/keys/ca.pem" "$T/keys/ca-key.pem" "$D/new-ca/ca.pem"
  step s7-source ok "refused: §7 the source CA as verify-only beside the receipt's CA" -- refused_cp tsource "$T/etc/t-source.json"
  refusal s7-source "restored installation keys are missing"
else
  note "§7 not drilled: no PostgreSQL 16 client tools (pg_restore must match the server major)"
fi
#### K3 rolling rotation (OPS-05 K2b cutover and K3; owner decisions 2026-12-05, K4 Q4 and Q7) ####
# The surviving node A2 runs a K3 agent: the new CA is staged on it by the
# node-local trust-stage, the cut-over waits for its report, node E (enrolled
# here, never staged) is the named exclusion, and A2 moves to the successor at
# its next rotation with no revocation or re-enrollment.
A2N=$D/nodes/A2
tstage() { "$B/shapebox" node trust-stage --node-ca-file "$A2N/node-ca.pem" --state-dir "$A2N/state" "$@"; }
step k3-node-ca-init ok "K3 successor CA (node-ca-init)" -- "$B/shapebox" node-ca-init --directory "$D/k3-ca"
read -r K3_PEM K3_DER K3_NOTAFTER < <("$B/drill-tool" hash "$D/k3-ca/ca.pem")
note "K3 successor pem=$K3_PEM der=$K3_DER not_after=$K3_NOTAFTER"
cfg "$D/etc/k3-staged.json" "$D/new-ca" "$D/k3-ca/ca.pem"
cfg "$D/etc/k3-swapped.json" "$D/k3-ca" "$D/new-ca/ca.pem"
cfg "$D/etc/k3-final.json" "$D/k3-ca"
cp "$D/etc/k3-staged.json" "$CONFIG"
step k3-start-staged ok "CP with the new CA active and the successor verify-only" -- start_cp k3staged
NEWE=$(ticket E ops36-node-E)
node_cfg E "$D/new-ca/ca.pem" "$NEWE"
step k3-enroll-E ok "node E enrolls (never staged: it will lag)" -- agent enroll E
step k3-stage ok "node-ca-rotation stage" -- vm node-ca-rotation stage --verify-ca-sha256 "$K3_DER"
step k3-heartbeat-A2-before ok "A2 heartbeats with its one-CA set" -- agent heartbeat A2
step k3-cutover-laggard fail "cutover refused while no node reports the successor" -- vm node-ca-rotation cutover --from-ca-sha256 "$NEW_DER" --to-ca-sha256 "$K3_DER"
refusal k3-cutover-laggard "does not report the successor CA"
step k3-status-staged ok "status lists the laggards" -- vm node-ca-rotation status
contains k3-laggard-A2 "A2 lags: its report lacks the successor" "$O/k3-status-staged.out" "\"node_id\":\"$NEWA\",\"reason\":\"not_trusted\""
contains k3-laggard-E "E lags: no report yet" "$O/k3-status-staged.out" "\"node_id\":\"$NEWE\",\"reason\":\"no_report\""
step k3-plan-A2 ok "trust-stage plan on A2 (writes nothing)" -- tstage --step stage --ca-cert "$D/k3-ca/ca.pem"
K3_TO=$("$B/drill-tool" jget "$O/k3-plan-A2.out" to_sha256)
check k3-plan-unchanged "the plan left node-ca.pem as it was" "$NEW_PEM" "$(sha256sum "$A2N/node-ca.pem" | cut -d' ' -f1)"
step k3-apply-wrong fail "trust-stage apply with another hash" -- tstage --step stage --ca-cert "$D/k3-ca/ca.pem" --apply --to-sha256 "$NEW_PEM"
refusal k3-apply-wrong "plan_changed"
step k3-apply-A2 ok "trust-stage apply on A2" -- tstage --step stage --ca-cert "$D/k3-ca/ca.pem" --apply --to-sha256 "$K3_TO"
check k3-file-A2 "node-ca.pem is the planned set" "$K3_TO" "$(sha256sum "$A2N/node-ca.pem" | cut -d' ' -f1)"
check k3-bound-before "identity.json binds the old file until the agent opens" "$NEW_PEM" "$("$B/drill-tool" jget "$A2N/state/identity.json" node_ca_sha256)"
step k3-heartbeat-A2 ok "A2 opens (rebinds) and reports the two-CA set" -- agent heartbeat A2
check k3-bound-after "identity.json binds the staged set" "$K3_TO" "$("$B/drill-tool" jget "$A2N/state/identity.json" node_ca_sha256)"
check k3-report-A2 "the CP stored A2's report of the staged set" "$K3_TO" "$(sqlq "SELECT capabilities->'node_ca_trust'->>'set_sha256' FROM nodes WHERE id='$NEWA'")"
step k3-cutover-E fail "cutover still refused: node E lags" -- vm node-ca-rotation cutover --from-ca-sha256 "$NEW_DER" --to-ca-sha256 "$K3_DER"
refusal k3-cutover-E "does not report the successor CA"
stop_cp
step k3-swapped-refused ok "refused: the successor active before the cut-over is recorded" -- refused_cp k3swap "$D/etc/k3-swapped.json"
refusal k3-swapped-refused "no cut-over is recorded"
step k3-restart-staged ok "CP restarts with the staged configuration" -- start_cp k3staged2
step k3-cutover ok "cutover with node E named as an exclusion" -- vm node-ca-rotation cutover --from-ca-sha256 "$NEW_DER" --to-ca-sha256 "$K3_DER" --exclude "$NEWE"
check k3-phase "phase is cut_over" cut_over "$("$B/drill-tool" jget "$O/k3-cutover.out" phase)"
K3_SPKI=$("$B/drill-tool" jget "$O/k3-cutover.out" to.spki_sha256)
NEW_SPKI=$("$B/drill-tool" jget "$O/k3-cutover.out" from.spki_sha256)
check k3-audit "one cut-over event and one exclusion event naming E" "1 1" "$(sqlq "SELECT count(*) FILTER (WHERE action='authority.node_ca.cutover'), count(*) FILTER (WHERE action='authority.node_ca.cutover_exclusion' AND target_id='$NEWE') FROM audit_events" | tr '\t' ' ')"
stop_cp
cp "$D/etc/k3-swapped.json" "$CONFIG"
step k3-start-swapped ok "CP restarts with the successor active, the old CA verify-only" -- start_cp k3swapped
step k3-heartbeat-A2-swapped ok "A2 still heartbeats on its old-CA certificate" -- agent heartbeat A2
step k3-rotate-A2 ok "A2 rotates under the successor (no revocation, no re-enrollment)" -- agent rotate A2
ROT_A2=$(ts)
check k3-issuer-A2 "A2's active certificate is the successor's" "$K3_DER" "$(sqlq "SELECT encode(issuer_sha256,'hex') FROM node_certificates WHERE node_id='$NEWA' AND status='active'")"
step k3-heartbeat-A2-new ok "A2 heartbeats under the successor" -- agent heartbeat A2
step k3-rotate-E fail "excluded node E refuses the successor" -- agent rotate E
refusal k3-rotate-E "issuer pin mismatch"
step k3-revoke-E ok "revoke the excluded node (an accepted loss)" -- vm node-revoke --node "$NEWE" --confirm "$NEWE"
step k3-demote-issuer fail "trust-stage refuses to demote the issuer of A2's certificate" -- tstage --step demote --spki-sha256 "$K3_SPKI"
refusal k3-demote-issuer "installed_issuer_required"
stop_cp
cp "$D/etc/k3-final.json" "$CONFIG"
step k3-start-final ok "CP restarts without the old CA" -- start_cp k3final
# A2 acknowledged its rotation, which retires its old certificate at once
# (internal/enrollment/rotation.go AcknowledgeRotation), and E is revoked: no
# usable certificate under the old CA is left, so retire needs no wait (the
# drill observed this; a node that has not rotated yet holds it up to an hour).
note "A2 rotated at $ROT_A2; certificates: $(sqlq "SELECT encode(issuer_sha256,'hex'), status FROM node_certificates WHERE node_id='$NEWA' ORDER BY not_after" | tr '\t\n' ' ;')"
step k3-retire ok "retire the old CA: the rotation ends" -- vm node-ca-rotation retire --ca-cert "$D/new-ca/ca.pem" --confirm "$NEW_DER"
check k3-steady "phase is steady again" steady "$("$B/drill-tool" jget "$O/k3-retire.out" phase)"
step k3-demote-plan ok "trust-stage plan: demote the old CA on A2" -- tstage --step demote --spki-sha256 "$NEW_SPKI"
K3_DEMOTED=$("$B/drill-tool" jget "$O/k3-demote-plan.out" to_sha256)
step k3-demote ok "trust-stage apply: demote" -- tstage --step demote --spki-sha256 "$NEW_SPKI" --apply --to-sha256 "$K3_DEMOTED"
step k3-heartbeat-A2-final ok "A2 heartbeats with the old CA recovery-only" -- agent heartbeat A2
check k3-report-final "the CP stored A2's report of the demoted set" "$K3_DEMOTED" "$(sqlq "SELECT capabilities->'node_ca_trust'->>'set_sha256' FROM nodes WHERE id='$NEWA'")"
step k3-restage-old fail "the demoted CA cannot be staged back" -- tstage --step stage --ca-cert "$D/new-ca/ca.pem"
refusal k3-restage-old "trust_member_reused"
stop_cp

DONE=1
note "done; diffs=$DIFFS"
