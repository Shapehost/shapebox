# lab02 QGA payload (one send per WHAT; runbook M, window W6): stage the pinned
# teardown tool revision r4 (lab-m5-teardown, gap G10) for the M5
# installed-transition installation. Prepend:
#   WHAT=dirs     create root 0700 .../m5-teardown-20261120 and its teardown-r4/;
#                 refuses an existing stage
#   WHAT=binary   after upload.py: make teardown-r4/lab-m5-teardown root 0500
#                 single-link and check its pin in this same call
#   WHAT=decision (only with REVOCATION=not-reached, M5-H7 = not-revoked): after
#                 upload.py placed revocation-decision.json in the stage, make it
#                 root 0600 single-link
# This text never names an installation path, the lab filesystem or the
# forwarding account, so the tool's process guard cannot see it.
set -u
refuse() { echo "refused: $*"; exit 2; }
case "${WHAT-}" in dirs|binary|decision) ;; *) refuse 'WHAT must be prepended as dirs, binary or decision' ;; esac
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
S=/opt/agents-cloud-lab/m5-teardown-20261120
B=$S/teardown-r4/lab-m5-teardown
# The SHA-256 of lab-m5-teardown built twice from r4's merge commit (runbook M.1).
TEARDOWN_SHA='1dc47bd4d19b581f9e46577667baee8c32b9fa3141392a57171beb8beb30f772'
set -e
umask 077
case "$WHAT" in
dirs)
  [ -e "$S" ] || [ -L "$S" ] && refuse "$S already exists"
  mkdir -m 0700 "$S" "$S/teardown-r4"
  stat -c '%U:%G %a %n' "$S" "$S/teardown-r4"
  ;;
binary)
  [[ $TEARDOWN_SHA =~ ^[0-9a-f]{64}$ ]] || refuse 'teardown binary pin is not filled in (pins PR after the r4 merge)'
  [ -d "$S/teardown-r4" ] && [ ! -L "$S/teardown-r4" ] && [ "$(stat -c '%u %a' "$S/teardown-r4")" = '0 700' ] || refuse 'teardown-r4 is not the root 0700 binary directory (send WHAT=dirs first)'
  [ -f "$B" ] && [ ! -L "$B" ] && [ "$(stat -c %h "$B")" = 1 ] || refuse 'binary is not a single-link regular file'
  shopt -s nullglob dotglob
  for p in "$S/teardown-r4"/*; do
    [ "${p##*/}" = lab-m5-teardown ] || refuse "teardown-r4 holds ${p##*/}"
  done
  chown root:root "$B"
  chmod 0500 "$B"
  echo "$TEARDOWN_SHA  $B" | sha256sum -c --strict -
  stat -c '%U:%G %a %h %s %n' "$B"
  ;;
decision)
  D=$S/revocation-decision.json
  [ -f "$D" ] && [ ! -L "$D" ] && [ "$(stat -c %h "$D")" = 1 ] && [ "$(stat -c %s "$D")" -le 4096 ] || refuse 'revocation-decision.json is not a single-link regular file of at most 4096 bytes'
  chown root:root "$D"
  chmod 0600 "$D"
  sha256sum "$D"
  ;;
esac
echo "teardown_r4_stage_${WHAT}_done"
