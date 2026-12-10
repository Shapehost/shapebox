#!/usr/bin/env bash
# Restore half of the local drill; runs inside the drill runner container only.
# Times the recovery from "disaster declared" to a serving restored control
# plane and checks refusal behavior of the restored installation's startup gate.
set -euo pipefail
umask 077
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
export PGUSER=${BASH_REMATCH[1]} PGPASSWORD=${BASH_REMATCH[2]} PGHOST=${BASH_REMATCH[3]} PGPORT=${BASH_REMATCH[4]} PGSSLMODE=disable PGPASSFILE=/dev/null
schema=$(sed -n 's/^ *"schema": "\([a-z0-9_]*\)".*/\1/p' $d/seed.json)
q() { $pg/psql -X -qAt -v ON_ERROR_STOP=1 -d agents_cloud_restored -c "SET search_path=$schema" -c "$1"; }

t0=$(ts) # disaster declared: source server and schema are gone
# The target database takes the backup's encoding and collation (the restore
# refuses any other), not those of the image the drill happens to use.
encoding=$(dbfield encoding); collation=$(dbfield collation); ctype=$(dbfield ctype)
$pg/psql -X -q -v ON_ERROR_STOP=1 -d postgres -c "CREATE DATABASE agents_cloud_restored TEMPLATE template0 ENCODING '$encoding' LC_COLLATE '$collation' LC_CTYPE '$ctype'"
# OPS-05 K1: the key bundle is checked in custody and never reaches the
# fenced target, which gets fresh authority keys of its own. OPS-05 K5 Q5a:
# the source execution key disposition is required; the drill's source key is
# not compromised.
$bin/control-plane-recovery verify-key-bundle --backup $d/backups/backup-1 --keys $d/key-custody/keys.bundle \
  --wrapping-key $d/key-custody/wrapping.key > $d/key-bundle.json
t1=$(ts)
$bin/control-plane-recovery restore --backup $d/backups/backup-1 --target-config $d/target/server.json --postgres-bin $pg \
  --mode fenced --source-execution-key retained --publication-backend $d/key-custody/publication-backend.json > $d/restore.json
t2=$(ts)
$bin/control-plane --config $d/target/server.json > $d/cp.out 2> $d/cp.err &
cp=$!
for _ in $(seq 600); do grep -q 'is serving' $d/cp.out && break; kill -0 $cp 2>/dev/null || break; sleep 0.05; done
grep -q 'is serving' $d/cp.out
t3=$(ts)
exec 3<>/dev/tcp/127.0.0.1/9443 && exec 3>&- # listener accepts connections

marker=$(q "SELECT count(*) FROM projects WHERE id='dr-after-backup'")
active_nodes=$(q "SELECT count(*) FROM nodes WHERE state<>'Revoked'")
live_sessions=$(q "SELECT count(*) FROM auth_sessions WHERE revoked_at IS NULL")
publications=$(q "SELECT count(*) FROM snapshot_publications WHERE state IN ('verified','released')")
kill $cp; wait $cp || true

# The startup gate must refuse impersonation, wrong keys, tampered or missing receipts.
refusal() { # name config
  if timeout 20 $bin/control-plane --config "$2" > $d/neg.out 2> $d/neg.err; then echo "\"$1\":\"STARTED\""; return; fi
  grep -q 'is serving' $d/neg.out && { echo "\"$1\":\"SERVED\""; return; }
  echo "\"$1\":\"refused: $(tr -d '"\n' < $d/neg.err | cut -c1-120)\""
}
sed 's#restore-receipt.json#tampered-receipt.json#' $d/target/server.json > $d/target/server-tampered.json
sed 's/"completed": true/"completed": false/' $d/target/restore-receipt.json > $d/target/tampered-receipt.json
sed 's#restore-receipt.json#absent-receipt.json#' $d/target/server.json > $d/target/server-missing.json
negatives="$(refusal impersonating_origin $d/target/server-impersonating.json),$(refusal wrong_execution_key $d/target/server-wrong-key.json),$(refusal source_keys $d/target/server-source-keys.json),$(refusal tampered_receipt $d/target/server-tampered.json),$(refusal missing_receipt $d/target/server-missing.json)"

cat > $d/results.json <<JSON
{
  "seed": $(cat $d/seed.json),
  "key_bundle_in_custody": $(cat $d/key-bundle.json),
  "restore_receipt": $(cat $d/restore.json),
  "timings_seconds": {
    "create_target_database": $(since $t0 $t1),
    "restore_cli": $(since $t1 $t2),
    "control_plane_start_to_serving": $(since $t2 $t3),
    "rto_disaster_declared_to_serving": $(since $t0 $t3)
  },
  "restored_state": {"post_backup_marker_rows": $marker, "active_node_identities": $active_nodes, "unrevoked_sessions": $live_sessions, "restorable_publications": $publications},
  "startup_refusals": {$negatives}
}
JSON
