#!/bin/bash
# usage: vm.sh <config> <role> <action> [--flag value ...]
# Allowlisted `vmctl user` commands against the configured lab02 loopback origin.
# Origin, CA, state directory and vmctl (digest-checked) come from the validated
# operator config; callers cannot override them. Allowed actions:
#   read-only: session projects templates machines operation watch nodes node-maintenance-plan
#   mutating:  delete --project P --machine M --request R --confirm M
#              (one named machine; --confirm must repeat the machine ID and is not passed on)
#              create --project P --template T --request R --confirm R
#              (the persistent-M1 live machine only: the role must be M1_ROLE, P, T
#              and R must equal M1_PROJECT, M1_TEMPLATE and M1_REQUEST-create from the
#              config, and --confirm must repeat R. Unless vmctl's record for R
#              already holds the server's answer (a response or a rejection, which
#              vmctl replays without sending anything), the project's inventory is
#              read first and every machine in it must be deleted, so this never
#              creates a second live machine. vmctl writes the record BEFORE it
#              sends, so a record without an answer may never have been admitted
#              and gets the inventory check too.)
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
  create) allowed="project template request confirm timeout" ;;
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
project="" machine="" template="" request="" confirm=""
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
    project|machine|template|operation|node) re=$id_re ;;
    confirm) re=$id_re; [ "$action" = create ] && re=$request_re ;;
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
    template) template=$value ;;
    request) request=$value ;;
    confirm) confirm=$value; continue ;;
  esac
  pass+=("--$name" "$value")
done

if [ "$action" = delete ]; then
  [ -n "$project" ] && [ -n "$machine" ] && [ -n "$request" ] || die "delete needs --project, --machine and --request"
  [ "$confirm" = "$machine" ] || die "delete needs --confirm repeating the exact --machine ID"
fi
if [ "$action" = create ]; then
  [ -n "$project" ] && [ -n "$template" ] && [ -n "$request" ] || die "create needs --project, --template and --request"
  [ "$confirm" = "$request" ] || die "create needs --confirm repeating the exact --request name"
fi

case $role in ''|*[!a-z0-9-]*) die "invalid role" ;; esac
out=$("$PY" -I "$here/operator_config.py" --helper vm --role "$role" "$cfg") || exit 2
ORIGIN="" INSTALL_DIR="" VMCTL="" M1_ROLE="" M1_PROJECT="" M1_TEMPLATE="" M1_REQUEST=""
while IFS='=' read -r key value; do
  case $key in
    ORIGIN) ORIGIN=$value ;;
    INSTALL_DIR) INSTALL_DIR=$value ;;
    VMCTL) VMCTL=$value ;;
    M1_ROLE) M1_ROLE=$value ;;
    M1_PROJECT) M1_PROJECT=$value ;;
    M1_TEMPLATE) M1_TEMPLATE=$value ;;
    M1_REQUEST) M1_REQUEST=$value ;;
  esac
done <<EOF
$out
EOF
[ -n "$ORIGIN" ] && [ -n "$INSTALL_DIR" ] && [ -n "$VMCTL" ] && [ -n "$M1_ROLE" ] && [ -n "$M1_PROJECT" ] \
  && [ -n "$M1_TEMPLATE" ] && [ -n "$M1_REQUEST" ] || die "config values missing"
state=$INSTALL_DIR/state-$role
if [ "$action" = create ]; then
  [ "$role" = "$M1_ROLE" ] || die "create runs only as M1_ROLE ($M1_ROLE)"
  [ "$project" = "$M1_PROJECT" ] || die "create --project must be M1_PROJECT"
  [ "$template" = "$M1_TEMPLATE" ] || die "create --template must be M1_TEMPLATE"
  [ "$request" = "$M1_REQUEST-create" ] || die "create --request must be M1_REQUEST-create ($M1_REQUEST-create)"
  # vmctl persists request-<name>.json before sending and adds the server's answer
  # (response or rejection) once it has one; only then is the same name a pure
  # replay. A record without an answer is resent with the same key, and the
  # request may never have been admitted, so it is checked like a new one.
  answered=$("$PY" -I -c 'import json,os,stat,sys
try:
 fd=os.open(sys.argv[1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 with os.fdopen(fd,"rb") as f:
  assert stat.S_ISREG(os.fstat(f.fileno()).st_mode)
  r=json.loads(f.read(1048576))
 print("yes" if r.get("response") is not None or r.get("rejection") else "no")
except Exception: print("no")' "$state/request-$request.json")
  if [ "$answered" != yes ]; then
    listing=$("$VMCTL" user machines --origin "$ORIGIN" --ca-file "$INSTALL_DIR/server-ca.pem" \
      --state-dir "$state" --project "$project") || die "the inventory read before create failed"
    printf '%s' "$listing" | "$PY" -I -c 'import json,sys
rows=json.load(sys.stdin)["machines"]
assert isinstance(rows,list)
sys.exit(0 if all(isinstance(m,dict) and m.get("desired_state")=="deleted" and m.get("observed_state")=="deleted" for m in rows) else 1)' \
      2>/dev/null || die "project $project has a machine that is not deleted (or an unreadable inventory); create refused"
  fi
fi
exec "$VMCTL" user "$action" --origin "$ORIGIN" --ca-file "$INSTALL_DIR/server-ca.pem" \
  --state-dir "$state" ${pass[@]+"${pass[@]}"}
