#!/usr/bin/env bash
# Local, isolated control-plane disaster-recovery drill.
#
# Creates only owned, uniquely named containers on one new internal Docker
# network: a source PostgreSQL 16 server, a separate target PostgreSQL 16
# server, a runner (PostgreSQL 16 image, for its client tools) and a SeaweedFS
# 4.53 S3 fixture sharing the runner's loopback. Nothing else is touched and
# everything owned (including anonymous volumes) is removed on exit. Credentials are random, written only to
# 0600 files in the private work directory and passed with --env-file.
#
#   control_plane_dr_drill.sh test  WORKDIR   # integration test with negatives
#   control_plane_dr_drill.sh drill WORKDIR   # measured CLI drill + CP startup
#   control_plane_dr_drill.sh drill-managed WORKDIR   # same CLI drill as a NOSUPERUSER database owner
#
# WORKDIR must be a new path under a private directory; binaries are built for
# the Docker host architecture from the current checkout (GOTOOLCHAIN=local,
# SHAPEBOX_DR_GO selects the pinned go binary).
set -euo pipefail
umask 077

mode=${1:?usage: control_plane_dr_drill.sh test|drill|drill-managed WORKDIR}
work=${2:?usage: control_plane_dr_drill.sh test|drill|drill-managed WORKDIR}
case "$mode" in test|drill|drill-managed) ;; *) echo "unknown mode" >&2; exit 2 ;; esac
repo=$(cd "$(dirname "$0")/../.." && pwd)
case "$work" in /*) ;; *) echo "WORKDIR must be absolute" >&2; exit 2 ;; esac
[ ! -e "$work" ] || { echo "WORKDIR must not exist" >&2; exit 2; }
mkdir -m 700 "$work" "$work/bin" "$work/secrets"

id=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
net="acdr-$id"
src="acdr-$id-src"; dst="acdr-$id-dst"; run="acdr-$id-run"; s3="acdr-$id-s3"
image_pg=${SHAPEBOX_DR_POSTGRES_IMAGE:-postgres:16}
image_s3=${SHAPEBOX_DR_S3_IMAGE:-chrislusf/seaweedfs:4.53}
pgbin=/usr/lib/postgresql/16/bin
go=${SHAPEBOX_DR_GO:-go} # the pinned Go1.27.3 toolchain binary
log="$work/drill.log"
now() { python3 -c 'import time; print(f"{time.time():.3f}")'; }
note() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$log"; }

cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then docker logs --tail 80 "$s3" > "$work/s3-fixture.log" 2>&1 || true; fi
  # -v also removes the anonymous data volumes the images declare.
  for c in "$s3" "$run" "$src" "$dst"; do docker rm -f -v "$c" >/dev/null 2>&1 || true; done
  docker network rm "$net" >/dev/null 2>&1 || true
  remaining=$(docker ps -a --filter "name=acdr-$id" --format '{{.Names}}' | wc -l | tr -d ' ')
  printf '{"drill_id":"%s","exit_status":%d,"remaining_owned_containers":%s,"network_removed":%s}\n' \
    "$id" "$status" "$remaining" "$(docker network inspect "$net" >/dev/null 2>&1 && echo false || echo true)" > "$work/cleanup.json"
  cat "$work/cleanup.json"
}
trap cleanup EXIT

rand() { od -An -N24 -tx1 /dev/urandom | tr -d ' \n'; }
src_pw=$(rand); dst_pw=$(rand); s3_key=$(rand); s3_secret=$(rand)
printf 'POSTGRES_PASSWORD=%s\n' "$src_pw" > "$work/secrets/src.env"
printf 'POSTGRES_PASSWORD=%s\n' "$dst_pw" > "$work/secrets/dst.env"
cat > "$work/secrets/s3.json" <<EOF
{"identities":[{"name":"drill","credentials":[{"accessKey":"$s3_key","secretKey":"$s3_secret"}],"actions":["Admin","Read","Write","List","Tagging"]}]}
EOF
chmod 644 "$work/secrets/s3.json" # read by the fixture's non-root user inside its own container only

arch=$(docker info --format '{{.Architecture}}')
case "$arch" in aarch64|arm64) goarch=arm64 ;; x86_64|amd64) goarch=amd64 ;; *) echo "unsupported $arch" >&2; exit 2 ;; esac
note "building linux/$goarch binaries at $(git -C "$repo" rev-parse HEAD)"
(cd "$repo" && export GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH=$goarch &&
  "$go" build -trimpath -o "$work/bin/control-plane" ./cmd/control-plane &&
  "$go" build -trimpath -o "$work/bin/control-plane-recovery" ./cmd/control-plane-recovery &&
  "$go" test -c -tags integration -o "$work/bin/machines.test" ./internal/machines)
chmod 755 "$work/bin" "$work/bin"/*

docker network create --internal "$net" >/dev/null
docker run -d --name "$src" --network "$net" --env-file "$work/secrets/src.env" -e POSTGRES_DB=agents_cloud "$image_pg" >/dev/null
docker run -d --name "$dst" --network "$net" --env-file "$work/secrets/dst.env" "$image_pg" >/dev/null
# Copy rather than bind-mount: the Docker VM may not share this host path.
# Work files live on bounded tmpfs in the runner so the backup's 1 GiB
# free-space floor does not depend on a shared Docker VM disk.
# The refusal test executes fake version probes in its private temporary directory.
docker run -d --name "$run" --network "$net" --tmpfs /tmp:rw,size=2g,mode=1777 --tmpfs /drill:rw,exec,size=2g,mode=700 --entrypoint sleep "$image_pg" infinity >/dev/null
docker exec "$run" mkdir -p -m 755 /opt/acdr/bin
docker cp "$work/bin/." "$run:/opt/acdr/bin/"
docker create --name "$s3" --network "container:$run" "$image_s3" \
  server -dir=/data -ip=127.0.0.1 -ip.bind=127.0.0.1 -s3 -s3.port=8333 -s3.config=/etc/acdr-s3.json -master.volumeSizeLimitMB=64 -volume.max=8 -volume.minFreeSpace=256MiB >/dev/null
docker cp "$work/secrets/s3.json" "$s3:/etc/acdr-s3.json"
docker start "$s3" >/dev/null
# TCP readiness: the image's temporary init server listens on the socket only.
for c in "$src" "$dst"; do
  for _ in $(seq 90); do docker exec "$c" pg_isready -q -h 127.0.0.1 -U postgres && break; sleep 1; done
  docker exec "$c" pg_isready -q -h 127.0.0.1 -U postgres
done
for _ in $(seq 60); do docker exec "$s3" sh -c 'echo "s3.bucket.create -name acdr" | weed shell -master=127.0.0.1:9333' >/dev/null 2>&1 && break; sleep 1; done
note "fixtures ready: $(docker exec "$run" $pgbin/pg_dump --version), $(docker exec "$s3" weed version 2>/dev/null | grep -m1 -i version)"

restore_user=postgres
restore_role=default
if [ "$mode" = drill-managed ]; then
  # Provision on the disposable target only. The runner receives just the new
  # login, never the administrator password. Use stdin to keep argv private.
  restore_user=drill
  restore_role=managed
  dst_pw=$(rand)
  [[ $dst_pw =~ ^[a-f0-9]{48}$ ]] || exit 1
  if ! docker exec -i "$dst" psql -X -q -w -U postgres -d postgres -v ON_ERROR_STOP=1 2>/dev/null <<EOF
CREATE ROLE drill LOGIN NOSUPERUSER NOCREATEROLE CREATEDB NOREPLICATION NOBYPASSRLS PASSWORD '$dst_pw';
EOF
  then
    echo "managed drill login creation failed" >&2
    exit 1
  fi
fi

cat > "$work/secrets/test.env" <<EOF
SHAPEBOX_TEST_DATABASE_URL=postgres://postgres:$src_pw@$src:5432/agents_cloud?sslmode=disable
SHAPEBOX_TEST_RESTORE_DATABASE_URL=postgres://$restore_user:$dst_pw@$dst:5432/postgres?sslmode=disable
SHAPEBOX_DR_ROLE=$restore_role
SHAPEBOX_TEST_POSTGRES_BIN=$pgbin
SHAPEBOX_TEST_S3_ENDPOINT=http://127.0.0.1:8333
SHAPEBOX_TEST_S3_BUCKET=acdr
SHAPEBOX_TEST_S3_ACCESS_KEY=$s3_key
SHAPEBOX_TEST_S3_SECRET_KEY=$s3_secret
EOF

if [ "$mode" = test ]; then
  docker exec --env-file "$work/secrets/test.env" -e TMPDIR=/drill -w /tmp "$run" /opt/acdr/bin/machines.test \
    -test.run 'TestControlPlaneDisasterRecovery$' -test.v -test.count=1 -test.timeout=15m 2>&1 | tee -a "$log"
  exit "${PIPESTATUS[0]}"
fi

# The drill seeds the source through the product flows and leaves the source
# installation files in /drill/source; the test exits before its cleanup.
docker exec --env-file "$work/secrets/test.env" -e SHAPEBOX_DR_DRILL_DIR=/drill -w /tmp "$run" /opt/acdr/bin/machines.test \
  -test.run '^TestControlPlaneDisasterRecoveryDrillSeed$' -test.v -test.count=1 -test.timeout=10m 2>&1 | tee -a "$log"
grep -q '^--- PASS: TestControlPlaneDisasterRecoveryDrillSeed ' "$log" ||
  { echo "drill seed did not pass" >&2; exit 1; }
# Disaster: the seed's fixture already dropped the source schema; also remove
# the whole source server so nothing can be read from the original.
docker rm -f -v "$src" >/dev/null
note "source server removed; restoring into the separate target server"
# docker cp cannot address tmpfs mounts; stream through exec instead.
docker exec -i "$run" sh -c 'cat > /drill/inner.sh' < "$repo/scripts/lab/control_plane_dr_drill_inner.sh"
docker exec --env-file "$work/secrets/test.env" "$run" bash /drill/inner.sh 2>&1 | tee -a "$log"
status=${PIPESTATUS[0]}
if ! docker exec "$run" cat /drill/results.json > "$work/results.json" 2>/dev/null || [ ! -s "$work/results.json" ]; then
  rm -f "$work/results.json"
  echo "drill results unavailable" >&2
  exit 1
fi
cat "$work/results.json"
exit "$status"
