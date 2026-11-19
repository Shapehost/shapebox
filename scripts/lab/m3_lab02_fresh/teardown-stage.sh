# lab02 QGA payload (one send per WHAT): stage the pinned step-4 teardown tool
# (docs/runbooks/m3-lab02-teardown.md, procedure step 3). Prepend:
#   WHAT=dirs       create root 0700 .../m3-teardown-20261118 and its teardown-2043a18de000/
#   WHAT=binary     after upload.py: make lab-m3-teardown root 0500 single-link and check
#                   its pin (421c981e…) in this same call
#   WHAT=decision   only for --revocation not-reached, after upload.py: make
#                   revocation-decision.json root 0600 and check its exact keys
# Like teardown-run.sh, this text never names an installation path or the
# forwarding account, so the tool's process guard cannot see it.
set -u
refuse() { echo "refused: $*"; exit 2; }
case "${WHAT-}" in dirs|binary|decision) ;; *) refuse 'WHAT must be prepended as dirs, binary or decision' ;; esac
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
S=/opt/agents-cloud-lab/m3-teardown-20261118
B=$S/teardown-2043a18de000/lab-m3-teardown
TEARDOWN_SHA=421c981e146bc20f44899630dcd2ee2e45afcb9c69dc29dc30175ad8309e40d4
set -e
umask 077
case "$WHAT" in
dirs)
  [ -e "$S" ] || [ -L "$S" ] && refuse "$S already exists"
  mkdir -m 0700 "$S" "$S/teardown-2043a18de000"
  stat -c '%U:%G %a %n' "$S" "$S/teardown-2043a18de000"
  ;;
binary)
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
