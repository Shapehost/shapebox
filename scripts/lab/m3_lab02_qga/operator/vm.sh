#!/bin/bash
# usage: vm.sh <config> <role> <action> [--flag value ...]
# Allowlisted `vmctl user` commands against the configured lab02 loopback origin.
# Origin, CA, state directory and vmctl (digest-checked) come from the validated
# operator config; callers cannot override them. Allowed actions:
#   read-only: session projects templates machines operation watch nodes node-maintenance-plan
#   mutating:  delete --project P --machine M --request R --confirm M
#              (one named machine; --confirm must repeat the machine ID and is not passed on)
# Every other action and flag is refused before vmctl runs (exit 2).
PY=/usr/bin/python3
here=$(cd -P "$(dirname "$0")" && pwd) || exit 2
die() { echo "vm.sh: refused: $*" >&2; exit 2; }
[ $# -ge 3 ] || die "usage: vm.sh <config> <role> <action> [--flag value ...]"
cfg=$1 role=$2 action=$3
shift 3

case $action in
  session|projects) allowed="timeout" ;;
  templates|machines) allowed="project timeout" ;;
  operation) allowed="project operation timeout" ;;
  watch) allowed="project operation interval timeout" ;;
  delete) allowed="project machine request confirm timeout" ;;
  # vmctl's operator commands take no --timeout.
  nodes) allowed="limit after" ;;
  node-maintenance-plan) allowed="node" ;;
  *) die "action '$action' is not on the allowlist" ;;
esac

id_re='^[0-9a-f][0-9a-f-]{7,63}$'
request_re='^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'
duration_re='^[0-9]{1,4}[sm]$'
limit_re='^[0-9]{1,4}$'
after_re='^[A-Za-z0-9._:+/=-]{1,256}$'
seen=" "
pass=()
project="" machine="" request="" confirm=""
while [ $# -gt 0 ]; do
  flag=$1
  name=${flag#--}
  [ "--$name" = "$flag" ] && [[ $name =~ ^[a-z][a-z-]*$ ]] || die "expected --flag, got '$flag'"
  case " $allowed " in *" $name "*) ;; *) die "flag --$name is not allowed for $action" ;; esac
  case $seen in *" $name "*) die "duplicate --$name" ;; esac
  seen="$seen$name "
  [ $# -ge 2 ] || die "--$name needs a value"
  value=$2
  shift 2
  case $name in
    project|machine|operation|node|confirm) re=$id_re ;;
    request) re=$request_re ;;
    timeout|interval) re=$duration_re ;;
    limit) re=$limit_re ;;
    after) re=$after_re ;;
    *) die "flag --$name has no validator" ;;
  esac
  [[ $value =~ $re ]] || die "invalid value for --$name"
  case $name in
    project) project=$value ;;
    machine) machine=$value ;;
    request) request=$value ;;
    confirm) confirm=$value; continue ;;
  esac
  pass+=("--$name" "$value")
done

if [ "$action" = delete ]; then
  [ -n "$project" ] && [ -n "$machine" ] && [ -n "$request" ] || die "delete needs --project, --machine and --request"
  [ "$confirm" = "$machine" ] || die "delete needs --confirm repeating the exact --machine ID"
fi

case $role in ''|*[!a-z0-9-]*) die "invalid role" ;; esac
out=$("$PY" -I "$here/operator_config.py" --helper vm --role "$role" "$cfg") || exit 2
ORIGIN="" INSTALL_DIR="" VMCTL=""
while IFS='=' read -r key value; do
  case $key in
    ORIGIN) ORIGIN=$value ;;
    INSTALL_DIR) INSTALL_DIR=$value ;;
    VMCTL) VMCTL=$value ;;
  esac
done <<EOF
$out
EOF
[ -n "$ORIGIN" ] && [ -n "$INSTALL_DIR" ] && [ -n "$VMCTL" ] || die "config values missing"
exec "$VMCTL" user "$action" --origin "$ORIGIN" --ca-file "$INSTALL_DIR/server-ca.pem" \
  --state-dir "$INSTALL_DIR/state-$role" ${pass[@]+"${pass[@]}"}
