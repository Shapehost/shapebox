#!/usr/bin/env bash
# Run only on a fresh hosted runner. Never reuse an existing Compose deployment.
set -euo pipefail
umask 077
refuse() {
    echo 'R8 needs a clean GitHub-hosted Linux AMD64 runner and the pinned candidate' >&2
    exit 1
}
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]] || refuse
[[ ${RUNNER_ARCH:-} == X64 && $(uname -sm) == 'Linux x86_64' ]] || refuse
[[ -z ${DOCKER_HOST:-} && -z ${DOCKER_CONTEXT:-} && -S /var/run/docker.sock ]] || refuse
[[ $(docker context show) == default ]] || refuse
[[ $(docker info --format '{{.OSType}}/{{.Architecture}}') == linux/x86_64 ]] || refuse
revision=9545c092636a53499151e3402d8b0bd927f2363e
head=$(git rev-parse HEAD) || refuse
state=$(git status --porcelain --ignored) || refuse
[[ $head == "$revision" && -z $state ]] || refuse
# Fail before supplying any project variables. Do not print the environment.
names=$(compgen -e) || refuse
if [[ $'\n'${names,,} =~ $'\n'(agents_|shapebox_|compose_) ]]; then
    echo 'Unexpected inherited project settings' >&2
    exit 1
fi
export COMPOSE_PROJECT_NAME=shapebox-dev SHAPEBOX_PLATFORM=linux/amd64 SHAPEBOX_HTTPS_PORT=8443
export SHAPEBOX_CONTROL_PLANE_IMAGE="shapebox-control-plane:r8-$revision"
export SHAPEBOX_POSTGRES_IMAGE=postgres:16.16-trixie@sha256:dd2bf3ce2dc83a81674cf7f217fcfd8a5009a4b325dda5b843bfee82a06cff6f
work=$(mktemp -d "$RUNNER_TEMP/r8-compose.XXXXXXXX")
compose() { docker compose -f packaging/compose.yaml "$@" </dev/null; }
empty_host() {
    docker ps -aq >"$work/containers" || return 1
    docker volume ls -q >"$work/volumes" || return 1
    docker network ls --filter type=custom -q >"$work/networks" || return 1
    [[ ! -s $work/containers && ! -s $work/volumes && ! -s $work/networks ]]
}
empty_host
echo "Native Linux AMD64 candidate $revision"
docker compose version
docker pull --platform linux/amd64 "$SHAPEBOX_POSTGRES_IMAGE" >/dev/null
docker build --platform linux/amd64 --file packaging/control-plane/Dockerfile \
    --build-arg REVISION="$revision" --tag "$SHAPEBOX_CONTROL_PLANE_IMAGE" .
for image in "$SHAPEBOX_CONTROL_PLANE_IMAGE" "$SHAPEBOX_POSTGRES_IMAGE"; do
    [[ $(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$image") == linux/amd64 ]]
done
[[ $(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$SHAPEBOX_CONTROL_PLANE_IMAGE") == "$revision" ]]
probe=$(docker create "$SHAPEBOX_CONTROL_PLANE_IMAGE")
docker cp "$probe:/usr/local/bin/." "$work/"
docker rm "$probe" >/dev/null
(
    cd "$work"
    sha256sum --strict -c - <<'HASHES'
4aa329f3b64a5cce1e55e9951f843bd3ae753d5fa4963a60a34639db3a7a6990  control-plane
4577d19800cbeb9654a51ea1b8278103c0145a01ca8fe22abbd89a2410260239  shapebox
495cc4ca5320d6f56f09ad441a45d289a6650a9973568c2818c0fd720d04b59a  dev-compose-init
HASHES
)
compose config --quiet
compose config >"$work/rendered"
check_names() {
    local rc=0
    grep -ciE 'agents[-_ ]?cloud' "$1" >"$work/count" || rc=$?
    [[ $rc == 1 && $(cat "$work/count") == 0 ]]
}
check_names "$work/rendered"
empty_host
cleanup() {
    local rc=$?
    trap - EXIT
    compose down --volumes >"$work/down" 2>&1 || exit 1
    empty_host || exit 1
    rm -rf -- "$work"
    echo 'Confirmed no containers, volumes or custom networks remain'
    exit "$rc"
}
trap cleanup EXIT
compose --profile tools run -T --rm --no-deps initialize >"$work/init" 2>&1
compose up -d --wait --wait-timeout 120 postgres control-plane
compose ps --format '{{.Name}} {{.State}}' | sort >"$work/services"
printf '%s\n' 'shapebox-dev-control-plane-1 running' 'shapebox-dev-postgres-1 running' | cmp - "$work/services"
docker volume ls -q | sort >"$work/volumes"
printf '%s\n' shapebox-dev_config shapebox-dev_database shapebox-dev_database-secret | cmp - "$work/volumes"
docker network ls --filter type=custom --format '{{.Name}}' | sort >"$work/networks"
printf '%s\n' shapebox-dev_backend shapebox-dev_frontend | cmp - "$work/networks"
db=$(compose exec -T postgres psql -U shapebox -d shapebox -Atc 'select current_database(), current_user')
[[ $db == 'shapebox|shapebox' ]]
compose cp control-plane:/run/shapebox/tls.crt "$work/tls.crt"
code=$(curl --noproxy '*' -sS --retry 20 --retry-connrefused --retry-delay 2 --max-time 5 \
    -o /dev/null -w '%{http_code}' --cacert "$work/tls.crt" https://localhost:8443/healthz)
[[ $code == 200 ]]
compose logs --no-color >"$work/logs"
test -s "$work/logs"
check_names "$work/logs"
echo 'Two running services, three volumes, two networks, database and user shapebox, trusted HTTPS 200'
echo 'Old names in environment, configuration and logs were all zero'
