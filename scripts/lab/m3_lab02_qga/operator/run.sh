#!/bin/bash
# usage: run.sh <config>
# One pinned runner invocation: RUNNER_CHECKOUT/scripts/lab/persistent_user_workflow.py
# (digest RUNNER_SHA256) with RUNNER_CONFIG into the new WORK_DIR. The config must
# validate first (`operator_config.py --helper start`): RUNNER_CONFIG bound to VMCTL
# and the executor in STAGE_DIR, WORK_DIR absent (a spent or reused work directory is
# refused), LOG_DIR holding no earlier run's files, a gate-watch.sh pass for this
# config at most 300 s old whose Docker engine is the one `docker` reaches now, and now inside the start slot after a node certificate
# rotation that rotation-watch.sh (still polling) observed. A refusal claims nothing,
# so the same config can start later. Records run.{started,pins,stdout,stderr,ended,rc},
# the Docker executor events and the sampler log in LOG_DIR. Exit 2 = refused before
# any run.
PY=/usr/bin/python3
here=$(cd -P "$(dirname "$0")" && pwd) || exit 2
die() { echo "run.sh: refused: $*" >&2; exit 2; }
[ $# -eq 1 ] || die "usage: run.sh <config>"
cfg=$1
out=$("$PY" -I "$here/operator_config.py" --helper start "$cfg") || exit 2
profile="" LOG_DIR="" WORK_DIR="" RUNNER_CHECKOUT="" RUNNER_SHA256="" RUNNER_CONFIG="" STAGE_DIR="" engine=""
while IFS='=' read -r key value; do
  case $key in
    COLIMA_PROFILE) profile=$value ;;
    LOG_DIR) LOG_DIR=$value ;;
    WORK_DIR) WORK_DIR=$value ;;
    RUNNER_CHECKOUT) RUNNER_CHECKOUT=$value ;;
    RUNNER_SHA256) RUNNER_SHA256=$value ;;
    RUNNER_CONFIG) RUNNER_CONFIG=$value ;;
    STAGE_DIR) STAGE_DIR=$value ;;
    START_DOCKER_ENGINE) engine=$value ;;
  esac
done <<EOF
$out
EOF
if [ -n "$profile" ]; then
  unset DOCKER_HOST
  export DOCKER_CONTEXT="colima-$profile"
fi
[ -n "$LOG_DIR" ] && [ -n "$WORK_DIR" ] && [ -n "$RUNNER_CHECKOUT" ] && [ -n "$RUNNER_SHA256" ] \
  && [ -n "$RUNNER_CONFIG" ] && [ -n "$STAGE_DIR" ] && [ -n "$engine" ] || die "config values missing"
# The gate measured one engine's VM; the executor must run on that same engine.
live=$(docker info --format '{{.Name}}/{{.MemTotal}}') || die "docker info failed"
[ "$live" = "$engine" ] || die "the Docker engine ($live) is not the one the gate measured ($engine)"
R=$RUNNER_CHECKOUT/scripts/lab/persistent_user_workflow.py
# Claim LOG_DIR exclusively: a second run.sh on the same config refuses here.
( set -o noclobber; date -u +%FT%TZ > "$LOG_DIR/run.started" ) 2>/dev/null || die "LOG_DIR already holds run.started"
{
  echo "operator_config_sha256=$(shasum -a 256 "$cfg" | cut -d' ' -f1)"
  echo "runner=$R"
  echo "runner_sha256=$RUNNER_SHA256"
  echo "runner_config_sha256=$(shasum -a 256 "$RUNNER_CONFIG" | cut -d' ' -f1)"
  echo "stage_dir=$STAGE_DIR"
  echo "work_dir=$WORK_DIR"
  echo "helpers_sha256=$(cd "$here" && shasum -a 256 operator_config.py run.sh sampler.sh gate-watch.sh rotation-watch.sh | cut -d' ' -f1 | tr '\n' ' ')"
  # The start decision: gate pass age and the rotation slot.
  printf '%s\n' "$out" | grep '^START_'
  echo "gate_passed=$(cat "$LOG_DIR/gate.passed")"
} > "$LOG_DIR/run.pins"
# Background jobs of a non-interactive shell ignore SIGINT, so an interrupted run.sh
# must stop them itself; docker events is also bounded by --until (6 h).
ev="" sp=""
trap '[ -n "$ev" ] && kill $ev 2>/dev/null; [ -n "$sp" ] && kill $sp 2>/dev/null' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
docker events --format '{{.Time}} {{.Type}} {{.Action}} {{.Actor.Attributes.name}} {{.Actor.Attributes.exitCode}}' \
  --filter label=agents-cloud.m3.executor --until "$(( $(date +%s) + 21600 ))" > "$LOG_DIR/docker-events.txt" 2>&1 &
ev=$!
"$here/sampler.sh" "$cfg" < /dev/null > /dev/null 2>> "$LOG_DIR/sampler.err" &
sp=$!
# -E -s: PYTHON* variables and the user site cannot load code into the pinned run;
# the runner's directory stays first on sys.path for its sibling imports.
"$PY" -B -E -s "$R" --config "$RUNNER_CONFIG" --work-dir "$WORK_DIR" > "$LOG_DIR/run.stdout" 2> "$LOG_DIR/run.stderr"
rc=$?
date -u +%FT%TZ > "$LOG_DIR/run.ended"
echo $rc > "$LOG_DIR/run.rc"
sleep 2
exit $rc
