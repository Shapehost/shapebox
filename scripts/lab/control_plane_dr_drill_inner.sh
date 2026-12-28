#!/usr/bin/env bash
# Restore half of the local drill; runs inside the drill runner container only.
# Times the recovery from "disaster declared" to a serving restored control
# plane and checks refusal behavior of the restored installation's startup gate.
set -euo pipefail
umask 077
if [[ ${SHAPEBOX_TEST_DATABASE_URL+x} || ${!SHAPEBOX_TEST_S3_*} ]]; then
  echo "unexpected source or bucket environment" >&2
  exit 1
fi
# The paths are fixed in the runner; the overrides exist for the unit test only.
d=${SHAPEBOX_DR_DRILL_DIR:-/drill}; bin=${SHAPEBOX_DR_BIN:-/opt/acdr/bin}; pg=${SHAPEBOX_DR_PG_BIN:-/usr/lib/postgresql/16/bin}
ts() { date +%s.%N; }
# One field of the backup's top-level "database" object in inventory.json
# (written by MarshalIndent, so the object's keys sit at four spaces), refused
# unless it is a single plain locale or encoding name.
dbfield() { # name
  local v
  v=$(sed -n '/^  "database": {$/,/^  }/p' "$d/backups/backup-1/inventory.json" | sed -n "s/^    \"$1\": \"\\(.*\\)\",\\{0,1\\}\$/\\1/p")
  [[ $v =~ ^[A-Za-z0-9_.@-]{1,64}$ ]] || { echo "inventory.json: database $1 missing or not a plain name" >&2; return 1; }
  printf '%s' "$v"
}
since() { awk -v a="$1" -v b="$2" 'BEGIN { printf "%.3f", b - a }'; }

# Target server credentials reach psql only through its environment.
[[ $SHAPEBOX_TEST_RESTORE_DATABASE_URL =~ ^postgres://([^:]+):([^@]+)@([^:/]+):([0-9]+)/ ]]
# Only psql needs these variables. Recovery uses its private URL files.
export -n SHAPEBOX_TEST_RESTORE_DATABASE_URL PGUSER PGPASSWORD PGHOST PGPORT PGSSLMODE PGPASSFILE
PGUSER=${BASH_REMATCH[1]} PGPASSWORD=${BASH_REMATCH[2]} PGHOST=${BASH_REMATCH[3]} PGPORT=${BASH_REMATCH[4]} PGSSLMODE=disable PGPASSFILE=/dev/null
schema=$(sed -n 's/^ *"schema": "\([a-z0-9_]*\)".*/\1/p' "$d/seed.json")
[[ $schema =~ ^[a-z_][a-z0-9_]*$ ]] || { echo "unexpected drill schema" >&2; exit 1; }
target_db=shapebox_restored
[[ $(<"$d/target/database-url") == */"$target_db"\?* ]] || { echo "unexpected drill target database" >&2; exit 1; }
target_psql() (
  export PGUSER PGPASSWORD PGHOST PGPORT PGSSLMODE PGPASSFILE
  exec "$pg/psql" "$@"
)
q() { target_psql -X -qAt -v ON_ERROR_STOP=1 -d "$target_db" -c "SET search_path=$schema" -c "$1"; }

# The drill is a self-contained fixture. Match the exact withSearchPath URL
# used by the CLI so a check on a different login or host cannot certify it.
check_managed() {
  local database=$1 result prefix="postgres://drill:$PGPASSWORD@$PGHOST:$PGPORT"
  # The fixture generates a plain credential and one host. Reject forms
  # libpq could split or interpret differently from the CLI URL parser.
  [[ $PGPASSWORD =~ ^[a-zA-Z0-9._~-]+$ &&
     $PGHOST =~ ^[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?$ &&
     $PGPORT =~ ^[1-9][0-9]{0,4}$ && $PGPORT -le 65535 &&
     $SHAPEBOX_TEST_RESTORE_DATABASE_URL == "$prefix/postgres?sslmode=disable" &&
     $(<"$d/target/database-url") == "$prefix/$target_db?search_path=$schema&sslmode=disable" ]] ||
    { echo "managed drill target mismatch" >&2; return 1; }
  result=$(target_psql -X -qAt -w -v ON_ERROR_STOP=1 -d "$database" -c "
    SELECT current_user = 'drill' AND session_user = current_user
      AND rolcanlogin AND rolcreatedb AND NOT rolsuper AND NOT rolcreaterole
      AND NOT rolreplication AND NOT rolbypassrls
      AND NOT EXISTS (SELECT FROM pg_auth_members WHERE member = r.oid)
      AND current_database() = '$database'
      AND (current_database() = 'postgres' OR
           (SELECT datdba FROM pg_database WHERE datname = current_database()) = r.oid)
    FROM pg_roles r WHERE rolname = current_user")
  [[ $result == t ]] || { echo "managed drill role not confirmed" >&2; return 1; }
}
pin=$(sed -n 's/^  "backup_manifest_sha256": "\([a-f0-9]\{64\}\)",$/\1/p' "$d/seed.json")
[[ $pin =~ ^[0-9a-f]{64}$ ]] || { echo "missing or ambiguous seed manifest pin" >&2; exit 1; }
[[ $# == 1 && $pin == "$1" ]] || { echo "retained manifest pin mismatch" >&2; exit 1; }
t0=$(ts) # disaster declared: source server and schema are gone
# Only the managed fixture has the exact disposable maintenance URL and
# login checks below. Scratch metadata is unfenced. No service connects
# to this temporary database or changes database names during verification.
verify_scratch() (
  url=$(mktemp "$d/target/scratch-url.XXXXXXXX")
  trap 'rm -f -- "$url"' EXIT
  printf '%s' "$SHAPEBOX_TEST_RESTORE_DATABASE_URL" > "$url"
  report="$d/scratch.json"
  "$bin/control-plane-recovery" verify-restore --backup-manifest-sha256 "$pin" \
    --backup "$d/backups/backup-1" --scratch-database-url "$url" --postgres-bin "$pg" \
    > "$report" 2> "$d/scratch.err"
  [[ ! -s $d/scratch.err ]] || return 1
  # Avoid requiring Python in the runner. Reconstruct the CLI's indented
  # reply with the original inventory totals and compare down to the LF.
  scratch=$(sed -n 's/^  "scratch_database": "\(ac_backup_verify_[0-9a-f]\{32\}\)",$/\1/p' "$report")
  elapsed=$(sed -n 's/^  "duration_ms": \([0-9]*\),$/\1/p' "$report")
  tables=$(sed -n '/^  "inventory": {$/,/^  }/s/^    "tables": \([0-9]*\),$/\1/p' "$d/seed.json")
  rows=$(sed -n '/^  "inventory": {$/,/^  }/s/^    "rows": \([0-9]*\),$/\1/p' "$d/seed.json")
  [[ $scratch =~ ^ac_backup_verify_[0-9a-f]{32}$ && $elapsed =~ ^(0|[1-9][0-9]*)$ &&
     $tables =~ ^[1-9][0-9]*$ && $rows =~ ^[1-9][0-9]*$ ]] || return 1
  cmp -s "$report" - <<EOF
{
  "scratch_database": "$scratch",
  "tables": $tables,
  "rows": $rows,
  "duration_ms": $elapsed,
  "scratch_database_dropped": true
}
EOF
)
# Keep the original installation path absent until the restored service
# has exited. The negative key probe later needs the original files.
[[ -d $d/source && ! -L $d/source ]] || exit 1
held=$(mktemp -d "$d/held.XXXXXXXX")
mv "$d/source" "$held/source"
source_absent() { [[ ! -e $d/source && ! -L $d/source ]]; }
source_absent
scratch_result=null
managed_verified=false
case ${SHAPEBOX_DR_ROLE:-default} in
  default) ;;
  managed)
    check_managed postgres
    verify_scratch
    scratch_result=$(<"$d/scratch.json")
    ;;
  *) echo "unknown drill role" >&2; exit 1 ;;
esac

# The target database takes the backup's encoding and collation (the restore
# refuses any other), not those of the image the drill happens to use.
encoding=$(dbfield encoding); collation=$(dbfield collation); ctype=$(dbfield ctype)
target_psql -X -q -v ON_ERROR_STOP=1 -d postgres -c "CREATE DATABASE $target_db TEMPLATE template0 ENCODING '$encoding' LC_COLLATE '$collation' LC_CTYPE '$ctype'"
# OPS-05 K1: the key bundle is checked in custody and never reaches the
# fenced target, which gets fresh authority keys of its own. OPS-05 K5 Q5a:
# the source execution key disposition is required; the drill's source key is
# not compromised.
$bin/control-plane-recovery verify-key-bundle --backup-manifest-sha256 "$pin" --backup $d/backups/backup-1 --keys $d/key-custody/keys.bundle \
  --wrapping-key $d/key-custody/wrapping.key > $d/key-bundle.json
t1=$(ts)
$bin/control-plane-recovery restore --backup-manifest-sha256 "$pin" --backup $d/backups/backup-1 --target-config $d/target/server.json --postgres-bin $pg \
  --mode fenced --source-execution-key retained --publication-backend $d/key-custody/publication-backend.json > $d/restore.json 2> "$d/restore.err" || {
  echo "restore failed, keep target offline and reconcile" >&2
  exit 1
}
# Cleanup sync failure is a post-commit warning, even with exit status
# zero and byte-identical receipts. Never retry or start on uncertainty.
if [[ -s $d/restore.err ]]; then
  echo "restore emitted a diagnostic, keep target offline and reconcile" >&2
  exit 1
fi
if [[ ${SHAPEBOX_DR_ROLE:-default} == managed ]]; then
  check_managed "$target_db"
  managed_verified=true
fi
# Retain the successful CLI result separately from the startup file.
# The fixture generator writes one JSON object with no leading whitespace.
if command -v sha256sum >/dev/null; then
  digest=$(sha256sum < "$d/restore.json")
else
  digest=$(shasum -a 256 < "$d/restore.json")
fi
digest=${digest%% *}
[[ $digest =~ ^[0-9a-f]{64}$ && -s $d/restore.json ]]
cmp -s "$d/restore.json" "$d/target/restore-receipt.json" ||
  { echo "restore receipt differs from CLI output" >&2; exit 1; }
config=$(<"$d/target/server.json")
[[ $config == '{'* ]]
printf '{"recovery_receipt_sha256":"%s",%s\n' "$digest" "${config:1}" > "$d/target/server-pinned.json"
t2=$(ts)
$bin/control-plane --config $d/target/server-pinned.json > $d/cp.out 2> $d/cp.err &
cp=$!
trap 'kill "$cp" 2>/dev/null || true; wait "$cp" 2>/dev/null || true' EXIT
for _ in $(seq 600); do grep -q 'is serving' $d/cp.out && break; kill -0 $cp 2>/dev/null || break; sleep 0.05; done
grep -q 'is serving' $d/cp.out
# Include verified TLS and database-backed readiness in the serving time.
# Pass no source, target or bucket credentials to the probe.
env -i SHAPEBOX_DR_PROBE=1 "$bin/machines.test" \
  -test.run '^TestRecoveryDrillHTTPS$' -test.v -test.count=1 -test.timeout=20s > "$d/api.log" 2>&1
grep -q '^--- PASS: TestRecoveryDrillHTTPS ' "$d/api.log"
t3=$(ts)

marker=$(q "SELECT count(*) FROM projects WHERE id='dr-after-backup'")
original=$(q "SELECT count(*) FROM projects WHERE id='project'")
active_nodes=$(q "SELECT count(*) FROM nodes WHERE state<>'Revoked'")
live_sessions=$(q "SELECT count(*) FROM auth_sessions WHERE revoked_at IS NULL")
publications=$(q "SELECT count(*) FROM snapshot_publications WHERE state IN ('verified','released')")
# A missing identity or deleted session does not demonstrate fencing.
revoked=$(q "SELECT count(*) FROM nodes WHERE state='Revoked' AND revoked_at IS NOT NULL")
retired=$(q "SELECT count(*) FROM node_certificates WHERE status='retired'")
other_certs=$(q "SELECT count(*) FROM node_certificates WHERE status IS DISTINCT FROM 'retired'")
sessions=$(q "SELECT count(*) FROM auth_sessions WHERE revoked_at IS NOT NULL")
seed_session=$(q "SELECT count(*) FROM auth_sessions WHERE id='dr-session' AND user_id='operator' AND revoked_at IS NOT NULL")
expired=$(q "SELECT count(*) FROM auth_bootstrap WHERE singleton AND consumed_at IS NULL AND expires_at<=clock_timestamp()")
[[ $revoked =~ ^[1-9][0-9]*$ && $retired =~ ^[1-9][0-9]*$ && $sessions =~ ^[1-9][0-9]*$ &&
   $other_certs == 0 && $seed_session == 1 && $expired == 1 &&
   $original == 1 && $marker == 0 && $active_nodes == 0 && $live_sessions == 0 && $publications == 1 ]] ||
  { echo "unexpected restored state" >&2; exit 1; }
kill $cp; wait $cp || true
trap - EXIT
source_absent
mv "$held/source" "$d/source"
rmdir "$held"

# The startup gate must refuse impersonation, wrong keys, tampered or missing receipts.
refusal() { # name config
  local rc=0 expected=receipt
  case "$1" in wrong_execution_key|source_keys) expected=keys ;; esac
  timeout 20 $bin/control-plane --config "$2" > $d/neg.out 2> $d/neg.err || rc=$?
  # Receipt checks precede database preparation. The two key checks run
  # after this fixture's owner-role warning. Reject mixed or partial output.
  if [[ $expected == keys ]]; then
    printf '%s\n' "audit_role_split: off: the control plane's database role owns the audit tables and can disable their triggers; configure database_runtime_role and migration_database_url_file (docs/operator/audit.md#database-role-split)" \
      "control plane failed: restored installation keys are missing, do not match the restored metadata, or are the source installation's keys" > "$d/expected.err"
  else
    printf '%s\n' "control plane failed: restored installation receipt is missing, incomplete or does not match configuration" > "$d/expected.err"
  fi
  if [[ $rc != 1 || -s $d/neg.out ]] || ! cmp -s "$d/expected.err" "$d/neg.err"; then
    echo "$1: expected restored installation $expected refusal, exit $rc" >&2
    return 1
  fi
  echo "\"$1\":\"refused: restored installation $expected\""
}
sed 's#restore-receipt.json#tampered-receipt.json#' $d/target/server.json > $d/target/server-tampered.json
sed 's/"completed": true/"completed": false/' $d/target/restore-receipt.json > $d/target/tampered-receipt.json
sed 's#restore-receipt.json#absent-receipt.json#' $d/target/server.json > $d/target/server-missing.json
# Only whitespace changes. The JSON remains valid, so the pin must fail.
sed 's#restore-receipt.json#changed-receipt.json#' "$d/target/server-pinned.json" > "$d/target/server-changed.json"
{ cat "$d/restore.json"; printf ' '; } > "$d/target/changed-receipt.json"
negatives=""
for probe in impersonating_origin wrong_execution_key source_keys tampered_receipt missing_receipt changed_receipt; do
  case "$probe" in
    impersonating_origin) suffix=impersonating ;;
    wrong_execution_key) suffix=wrong-key ;;
    source_keys) suffix=source-keys ;;
    *) suffix=${probe%_receipt} ;;
  esac
  result=$(refusal "$probe" "$d/target/server-$suffix.json")
  negatives="${negatives:+$negatives,}$result"
done

cat > $d/results.json <<JSON
{
  "managed_restore_role_verified": $managed_verified,
  "restored_https": {"healthz": "serving", "readyz": "ready"},
  "pre_backup_project_rows": $original,
  "seed": $(cat $d/seed.json),
  "scratch_verification": $scratch_result,
  "key_bundle_in_custody": $(cat $d/key-bundle.json),
  "restore_receipt": $(cat $d/restore.json),
  "disaster_declared_unix": $t0,
  "timings_seconds": {
    "create_target_database": $(since $t0 $t1),
    "restore_cli": $(since $t1 $t2),
    "control_plane_start_to_serving": $(since $t2 $t3),
    "rto_disaster_declared_to_serving": $(since $t0 $t3)
  },
  "restored_state": {"post_backup_marker_rows": $marker, "active_node_identities": $active_nodes, "unrevoked_sessions": $live_sessions, "restorable_publications": $publications},
  "observed_fencing": {"revoked_nodes": $revoked, "retired_node_certificates": $retired, "revoked_auth_sessions": $sessions, "expired_bootstrap_tokens": $expired},
  "startup_refusals": {$negatives}
}
JSON
