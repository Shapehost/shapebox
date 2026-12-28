#!/usr/bin/env bash
# A private synthetic fixture on the ephemeral runner. Do not retain or
# print its seed, CLI responses, environment, startup logs or credentials.
set -euo pipefail
umask 077
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
[[ $(uname -m) == x86_64 && $(go env GOVERSION) == go1.27.3 ]]
unset DOCKER_CONTEXT DOCKER_TLS_VERIFY DOCKER_CERT_PATH
export DOCKER_HOST=unix:///var/run/docker.sock
export SHAPEBOX_DR_GO="$(command -v go)"
export SHAPEBOX_DR_POSTGRES_IMAGE=mirror.gcr.io/library/postgres:16.16-trixie@sha256:dd2bf3ce2dc83a81674cf7f217fcfd8a5009a4b325dda5b843bfee82a06cff6f
export SHAPEBOX_DR_S3_IMAGE=chrislusf/seaweedfs:4.53@sha256:ccad23e18639c8b98cee17e7100b95830a06077b56d8e5b006d6dcf8ec5e94a0
for image in "$SHAPEBOX_DR_POSTGRES_IMAGE" "$SHAPEBOX_DR_S3_IMAGE"; do
  # Retry only the pinned download, before creating any fixture state.
  for attempt in 1 2 3; do
    if docker pull --quiet "$image"; then
      break
    fi
    if (( attempt == 3 )); then
      echo 'Pinned recovery image download failed after three attempts' >&2
      exit 1
    fi
    sleep "$((attempt * 5))"
  done
done
private=$(mktemp -d "${RUNNER_TEMP:?}/managed-dr.XXXXXXXX")
trap 'rm -rf -- "$private"' EXIT
work=$private/drill
rc=0
bash scripts/lab/control_plane_dr_drill.sh drill-managed "$work" >"$private/log" 2>&1 || rc=$?
python3 -IB - "$work" "$rc" <<'PYTHON'
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])
if not (root / 'cleanup.json').is_file():
    sys.exit('No managed drill cleanup record')
cleanup = json.loads((root / 'cleanup.json').read_bytes())
if (type(cleanup.get('remaining_owned_containers')) is not int
        or cleanup['remaining_owned_containers'] != 0
        or cleanup.get('network_removed') is not True or cleanup.get('volumes_removed') is not True):
    sys.exit('Disposable fixture cleanup incomplete')
print('Verified managed drill cleanup of containers, network and volumes')
if sys.argv[2] != '0' or type(cleanup.get('exit_status')) is not int or cleanup['exit_status'] != 0:
    stage = 'building binaries'
    if (root / 'bin/machines.test').exists():
        stage = 'starting fixtures'
    if (root / 'secrets/test.env').exists():
        stage = 'checking private bucket access'
    if (root / 'drill.log').exists() and b'--- PASS: TestRecoveryDrillBucket ' in (root / 'drill.log').read_bytes():
        stage = 'checking restored HTTPS probe'
        if b'--- PASS: TestRecoveryDrillHTTPSRefusals ' in (root / 'drill.log').read_bytes():
            stage = 'seeding recovery source'
    if (root / 'seed.json').exists():
        stage = 'after seed'
    if (root / 'unverified-results.json').exists():
        stage = 'validating results'
    sys.exit('Managed restore failed ' + stage)
PYTHON
grep -q '^--- PASS: TestRecoveryDrillBucket ' "$work/drill.log"
grep -q '^--- PASS: TestRecoveryDrillHTTPSRefusals ' "$work/drill.log"
grep -q '^--- PASS: TestControlPlaneDisasterRecoveryDrillSeed ' "$work/drill.log"
python3 -IB scripts/lab/check_dr_custody.py "$work/seed.json" "$work/results.json" managed
echo 'Verified managed CLI recovery, restored HTTPS health and database readiness, authority replacement, fenced state and six startup refusals'
