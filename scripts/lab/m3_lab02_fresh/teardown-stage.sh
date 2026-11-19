# lab02 QGA payload (one send per WHAT): stage the pinned step-4 teardown tool
# (docs/runbooks/m3-lab02-teardown.md, procedure step 3). Prepend:
#   WHAT=dirs       first staging only: create root 0700 .../m3-teardown-20261118 and
#                   its teardown-r2/
#   WHAT=bindir     re-staging after the refused 19 November plan: the stage exists;
#                   create only teardown-r2/ in it, after checking that the stage holds
#                   only what that refused plan left (the old binary directory, the
#                   decision record and a state/ directory holding only its lock)
#   WHAT=binary     after upload.py: make teardown-r2/lab-m3-teardown root 0500
#                   single-link and check its pin in this same call
#   WHAT=decision   only for --revocation not-reached, after upload.py: make
#                   revocation-decision.json root 0600 and check its exact keys
# teardown-r2 is the tool revision that accepts the helper's delegated supervisor
# cgroup; the 2043a18d binary (421c981e…) stays where it is, unused.
# Like teardown-run.sh, this text never names an installation path or the
# forwarding account, so the tool's process guard cannot see it.
set -u
refuse() { echo "refused: $*"; exit 2; }
case "${WHAT-}" in dirs|bindir|binary|decision) ;; *) refuse 'WHAT must be prepended as dirs, bindir, binary or decision' ;; esac
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
S=/opt/agents-cloud-lab/m3-teardown-20261118
B=$S/teardown-r2/lab-m3-teardown
# The SHA-256 of the binary built from this revision's merge commit (fresh-cycle runbook B.1).
TEARDOWN_SHA='<pinned at merge>'
set -e
umask 077
case "$WHAT" in
dirs)
  [ -e "$S" ] || [ -L "$S" ] && refuse "$S already exists (re-staging uses WHAT=bindir)"
  mkdir -m 0700 "$S" "$S/teardown-r2"
  stat -c '%U:%G %a %n' "$S" "$S/teardown-r2"
  ;;
bindir)
  [ -d "$S" ] && [ ! -L "$S" ] && [ "$(stat -c '%u %a' "$S")" = '0 700' ] || refuse "$S is not the existing root 0700 stage"
  [ -e "$S/teardown-r2" ] || [ -L "$S/teardown-r2" ] && refuse "$S/teardown-r2 already exists"
  for n in $(ls -A "$S"); do
    case "$n" in teardown-2043a18de000|revocation-decision.json|state) ;; *) refuse "unexpected stage entry $n" ;; esac
  done
  if [ -e "$S/state" ] || [ -L "$S/state" ]; then
    [ -d "$S/state" ] && [ ! -L "$S/state" ] && [ "$(stat -c '%u %a' "$S/state")" = '0 700' ] || refuse 'state is not a root 0700 directory'
    for n in $(ls -A "$S/state"); do
      [ "$n" = lock ] || refuse "state holds $n: a plan wrote more than its lock; review before re-planning"
    done
    if [ -e "$S/state/lock" ] || [ -L "$S/state/lock" ]; then
      [ -f "$S/state/lock" ] && [ ! -L "$S/state/lock" ] && [ "$(stat -c '%u %a %h %s' "$S/state/lock")" = '0 600 1 0' ] || refuse 'state/lock is not an empty root 0600 single-link file'
    fi
  fi
  mkdir -m 0700 "$S/teardown-r2"
  stat -c '%U:%G %a %h %s %n' "$S" "$S"/* "$S"/state/* 2>/dev/null || true
  ;;
binary)
  [[ $TEARDOWN_SHA =~ ^[0-9a-f]{64}$ ]] || refuse 'teardown binary pin is not filled in (pins PR after the teardown fix)'
  [ -f "$B" ] && [ ! -L "$B" ] && [ "$(stat -c %h "$B")" = 1 ] || refuse 'binary is not a single-link regular file'
  chown root:root "$B"
  chmod 0500 "$B"
  echo "$TEARDOWN_SHA  $B" | sha256sum -c --strict -
  stat -c '%U:%G %a %h %s %n' "$B"
  ;;
decision)
  D=$S/revocation-decision.json
  [ -f "$D" ] && [ ! -L "$D" ] && [ "$(stat -c %h "$D")" = 1 ] || refuse 'decision record is not a single-link regular file'
  # The same rules as the tool's readDecision (internal/m3teardown/plan.go): at most
  # 4096 bytes, exactly these keys, version the integer 1, each text 1..1024 bytes.
  python3 -I -c 'import json,os,sys
assert os.path.getsize(sys.argv[1])<=4096
def once(pairs):
    assert len(pairs)==len(dict(pairs)), "duplicate key"
    return dict(pairs)
d=json.load(open(sys.argv[1],"rb"),object_pairs_hook=once)
assert sorted(d)==["decided_by","decision","node_id","reason","reference","version"], sorted(d)
assert type(d["version"]) is int and d["version"]==1 and d["node_id"]=="a29b9f4691c8a799a6e3359ac8bf3351" and d["decision"]=="teardown_without_revocation"
assert all(isinstance(d[k],str) and d[k].strip() and len(d[k].encode())<=1024 for k in ("reason","decided_by","reference"))
print("decision_record_ok")' "$D" || refuse 'decision record keys or values differ from the runbook'
  chown root:root "$D"
  chmod 0600 "$D"
  stat -c '%U:%G %a %n' "$D"
  sha256sum "$D"
  ;;
esac
echo "teardown_stage_${WHAT}_done"
