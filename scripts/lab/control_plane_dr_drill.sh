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

rand() { od -An -N24 -tx1 /dev/urandom | tr -d ' \n'; }
# Resource names are for DNS and display only. A name collision or a failed
# create can leave an unrelated container under the requested name.
owner="shapebox.drill=$(rand)"
[[ $owner =~ ^shapebox[.]drill=[0-9a-f]{48}$ ]] || exit 1
# Freeze the CLI selection even if the user's default context changes.
if [ -z "${DOCKER_CONTEXT:-}" ] && [ -z "${DOCKER_HOST:-}" ]; then
  DOCKER_CONTEXT=$(docker context show)
  test -n "$DOCKER_CONTEXT"
  export DOCKER_CONTEXT
fi
daemon=$(docker info --format '{{.ID}}')
test -n "$daemon"
same_daemon() {
  local current
  current=$(docker info --format '{{.ID}}') && [ "$current" = "$daemon" ]
}
# Remember anonymous volumes before removing each container, including the
# source database removed before recovery. Never delete volumes by name.
volumes="$work/docker-volumes"
: >"$volumes"
record_volumes() {
  docker inspect --type container --format '{{range .Mounts}}{{if eq .Type "volume"}}{{println .Name}}{{end}}{{end}}' "$1" >>"$volumes"
}
owned_containers() {
  docker ps -aq --no-trunc --filter "label=$owner"
}
owned_networks() {
  docker network ls -q --no-trunc --filter "label=$owner"
}
cleanup() {
  local status=$? remaining=null removed=null volumes_removed=null inventory=true containers networks c mounted
  trap - EXIT
  if ! same_daemon; then
    status=1
  else
    if [ "$status" -ne 0 ] && [[ $s3 =~ ^[0-9a-f]{64}$ ]]; then
      docker logs --tail 80 "$s3" > "$work/s3-fixture.log" 2>&1 || true
    fi
    # Enumerate by an independent per-run label, even when Docker created a
    # resource but failed to return its ID. Never fall back to a name.
    if containers=$(owned_containers); then
      while IFS= read -r c; do
        [ -n "$c" ] || continue
        if ! [[ $c =~ ^[0-9a-f]{64}$ ]]; then status=1; continue; fi
        record_volumes "$c" || { inventory=false; status=1; }
        docker rm -f -v "$c" >/dev/null || status=1
      done <<< "$containers"
    else
      status=1
    fi
    if networks=$(owned_networks); then
      while IFS= read -r c; do
        [ -n "$c" ] || continue
        [[ $c =~ ^[0-9a-f]{64}$ ]] && docker network rm "$c" >/dev/null || status=1
      done <<< "$networks"
    else
      status=1
    fi
    if containers=$(owned_containers); then
      remaining=$(printf '%s\n' "$containers" | awk 'NF { n++ } END {print n+0}')
      [ "$remaining" = 0 ] || status=1
    else
      status=1
    fi
    if networks=$(owned_networks); then
      if [ -z "$networks" ]; then removed=true; else removed=false; status=1; fi
    else
      status=1
    fi
    if [ "$inventory" = true ] && mounted=$(docker volume ls -q); then
      volumes_removed=true
      while IFS= read -r c; do
        [ -n "$c" ] || continue
        if grep -Fqx -- "$c" <<< "$mounted"; then
          volumes_removed=false; status=1
        elif [ "$?" -ne 1 ]; then
          volumes_removed=null; status=1; break
        fi
      done < "$volumes"
    else
      status=1
    fi
    if ! same_daemon; then
      status=1; remaining=null; removed=null; volumes_removed=null
    fi
  fi
  printf '{"drill_id":"%s","exit_status":%d,"remaining_owned_containers":%s,"network_removed":%s,"volumes_removed":%s}\n' \
    "$id" "$status" "$remaining" "$removed" "$volumes_removed" > "$work/cleanup.json"
  cat "$work/cleanup.json"
  exit "$status"
}
trap cleanup EXIT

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

net=$(docker network create --internal --label "$owner" "$net")
[[ $net =~ ^[0-9a-f]{64}$ ]] || exit 1
src_host=$src
dst_host=$dst
src=$(docker run -d --label "$owner" --name "$src" --network "$net" --env-file "$work/secrets/src.env" -e POSTGRES_DB=agents_cloud "$image_pg")
[[ $src =~ ^[0-9a-f]{64}$ ]] || exit 1
dst=$(docker run -d --label "$owner" --name "$dst" --network "$net" --env-file "$work/secrets/dst.env" "$image_pg")
[[ $dst =~ ^[0-9a-f]{64}$ ]] || exit 1
# Copy rather than bind-mount: the Docker VM may not share this host path.
# Work files live on bounded tmpfs in the runner so the backup's 1 GiB
# free-space floor does not depend on a shared Docker VM disk.
# The refusal test executes fake version probes in its private temporary directory.
run=$(docker run -d --label "$owner" --name "$run" --network "$net" --tmpfs /tmp:rw,size=2g,mode=1777 --tmpfs /drill:rw,exec,size=2g,mode=700 --entrypoint sleep "$image_pg" infinity)
[[ $run =~ ^[0-9a-f]{64}$ ]] || exit 1
docker exec "$run" mkdir -p -m 755 /opt/acdr/bin
docker cp "$work/bin/." "$run:/opt/acdr/bin/"
s3=$(docker create --label "$owner" --name "$s3" --network "container:$run" "$image_s3" \
  server -dir=/data -ip=127.0.0.1 -ip.bind=127.0.0.1 -s3 -s3.port=8333 -s3.config=/etc/acdr-s3.json -master.volumeSizeLimitMB=64 -volume.max=8 -volume.minFreeSpace=256MiB)
[[ $s3 =~ ^[0-9a-f]{64}$ ]] || exit 1
docker cp "$work/secrets/s3.json" "$s3:/etc/acdr-s3.json"
docker start "$s3" >/dev/null
# TCP readiness: the image's temporary init server listens on the socket only.
for c in "$src" "$dst"; do
  for _ in $(seq 90); do docker exec "$c" pg_isready -q -h 127.0.0.1 -U postgres && break; sleep 1; done
  docker exec "$c" pg_isready -q -h 127.0.0.1 -U postgres
done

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

cat > "$work/secrets/restore.env" <<EOF
SHAPEBOX_TEST_RESTORE_DATABASE_URL=postgres://$restore_user:$dst_pw@${dst_host}:5432/postgres?sslmode=disable
SHAPEBOX_DR_ROLE=$restore_role
EOF
cat > "$work/secrets/test.env" <<EOF
SHAPEBOX_TEST_DATABASE_URL=postgres://postgres:$src_pw@${src_host}:5432/agents_cloud?sslmode=disable
SHAPEBOX_TEST_POSTGRES_BIN=$pgbin
SHAPEBOX_TEST_S3_ENDPOINT=http://127.0.0.1:8333
SHAPEBOX_TEST_S3_BUCKET=acdr
SHAPEBOX_TEST_S3_ACCESS_KEY=$s3_key
SHAPEBOX_TEST_S3_SECRET_KEY=$s3_secret
EOF

cat "$work/secrets/restore.env" >> "$work/secrets/test.env"

# Probe the private bucket without passing either database login.
grep '^SHAPEBOX_TEST_S3_' "$work/secrets/test.env" > "$work/secrets/bucket.env"
docker exec --env-file "$work/secrets/bucket.env" -e SHAPEBOX_DR_BUCKET_PROBE=1 -w /tmp "$run" /opt/acdr/bin/machines.test \
  -test.run '^TestRecoveryDrillBucket$' -test.v -test.count=1 -test.timeout=75s 2>&1 | tee -a "$log"
grep -q '^--- PASS: TestRecoveryDrillBucket ' "$log"
note "fixtures ready: $(docker exec "$run" $pgbin/pg_dump --version), $(docker exec "$s3" weed version 2>/dev/null | grep -m1 -i version)"

if [ "$mode" = test ]; then
  docker exec --env-file "$work/secrets/test.env" -e TMPDIR=/drill -w /tmp "$run" /opt/acdr/bin/machines.test \
    -test.run 'TestControlPlaneDisasterRecovery$' -test.v -test.count=1 -test.timeout=15m 2>&1 | tee -a "$log"
  exit "${PIPESTATUS[0]}"
fi

# Exercise the TLS probe and refusal cases before the measured recovery.
docker exec -w /tmp "$run" /opt/acdr/bin/machines.test \
  -test.run '^TestRecoveryDrillHTTPSRefusals$' -test.v -test.count=1 -test.timeout=45s 2>&1 | tee -a "$log"
grep -q '^--- PASS: TestRecoveryDrillHTTPSRefusals ' "$log"

# The drill seeds the source through the product flows and leaves the source
# installation files in /drill/source; the test exits before its cleanup.
docker exec --env-file "$work/secrets/test.env" -e SHAPEBOX_DR_DRILL_DIR=/drill -w /tmp "$run" /opt/acdr/bin/machines.test \
  -test.run '^TestControlPlaneDisasterRecoveryDrillSeed$' -test.v -test.count=1 -test.timeout=10m 2>&1 | tee -a "$log"
grep -q '^--- PASS: TestControlPlaneDisasterRecoveryDrillSeed ' "$log" ||
  { echo "drill seed did not pass" >&2; exit 1; }
# Preserve the seed outside the runner before removing the source.
docker exec "$run" cat /drill/seed.json > "$work/seed.json"
pin=$(python3 -IB "$repo/scripts/lab/check_dr_custody.py" --pin "$work/seed.json")
# Disaster: the seed's fixture already dropped the source schema; also remove
# the whole source server so nothing can be read from the original.
same_daemon
record_volumes "$src"
docker rm -f -v "$src" >/dev/null
note "source server removed; restoring into the separate target server"
# docker cp cannot address tmpfs mounts; stream through exec instead.
docker exec -i "$run" sh -c 'cat > /drill/inner.sh' < "$repo/scripts/lab/control_plane_dr_drill_inner.sh"
docker exec --env-file "$work/secrets/restore.env" "$run" bash /drill/inner.sh "$pin" 2>&1 | tee -a "$log"
status=${PIPESTATUS[0]}
if ! docker exec "$run" cat /drill/results.json > "$work/unverified-results.json" 2>/dev/null || [ ! -s "$work/unverified-results.json" ]; then
  rm -f "$work/unverified-results.json"
  echo "drill results unavailable" >&2
  exit 1
fi
if ! python3 -IB "$repo/scripts/lab/check_dr_custody.py" "$work/seed.json" "$work/unverified-results.json" "$restore_role"; then
  exit 1
fi
mv "$work/unverified-results.json" "$work/results.json"
cat "$work/results.json"
exit "$status"
