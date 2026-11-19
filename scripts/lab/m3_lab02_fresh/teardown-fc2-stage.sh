# lab02 QGA payload (one send per WHAT): stage the pinned step-4 teardown tool,
# revision r3, for the 19 November fresh installation (the fresh-cycle 2 teardown,
# docs/runbooks/m3-lab02-fresh-cycle.md, section "Fresh-cycle 2 teardown"). Prepend:
#   WHAT=dirs     create root 0700 .../m3-teardown-20261119 and its teardown-r3/;
#                 refuses an existing stage
#   WHAT=binary   after upload.py: make teardown-r3/lab-m3-teardown root 0500
#                 single-link and check its pin in this same call
# There is no decision record: this teardown's revocation path is fixed to revoked
# (node fb235e48… was revoked in fresh-cycle F/C), and the tool refuses a decision
# record when the plan says revoked.
# Like teardown-fc2-run.sh, this text never names an installation path or the
# forwarding account, so the tool's process guard cannot see it.
set -u
refuse() { echo "refused: $*"; exit 2; }
case "${WHAT-}" in dirs|binary) ;; *) refuse 'WHAT must be prepended as dirs or binary' ;; esac
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
S=/opt/agents-cloud-lab/m3-teardown-20261119
B=$S/teardown-r3/lab-m3-teardown
# The SHA-256 of the binary built from this revision's merge commit (fresh-cycle 2 teardown, step 3).
TEARDOWN_SHA='ba5e392c4d9123acbf12f56251b8cdb7ba56a257a13b9e24a92ecf8a77e24059'
set -e
umask 077
case "$WHAT" in
dirs)
  [ -e "$S" ] || [ -L "$S" ] && refuse "$S already exists"
  mkdir -m 0700 "$S" "$S/teardown-r3"
  stat -c '%U:%G %a %n' "$S" "$S/teardown-r3"
  ;;
binary)
  [[ $TEARDOWN_SHA =~ ^[0-9a-f]{64}$ ]] || refuse 'teardown binary pin is not filled in (pins PR after the r3 merge)'
  [ -d "$S/teardown-r3" ] && [ ! -L "$S/teardown-r3" ] && [ "$(stat -c '%u %a' "$S/teardown-r3")" = '0 700' ] || refuse 'teardown-r3 is not the root 0700 binary directory (send WHAT=dirs first)'
  [ -f "$B" ] && [ ! -L "$B" ] && [ "$(stat -c %h "$B")" = 1 ] || refuse 'binary is not a single-link regular file'
  # Only the binary may be in its directory (names compared whole).
  shopt -s nullglob dotglob
  for p in "$S/teardown-r3"/*; do
    [ "${p##*/}" = lab-m3-teardown ] || refuse "teardown-r3 holds ${p##*/}"
  done
  chown root:root "$B"
  chmod 0500 "$B"
  echo "$TEARDOWN_SHA  $B" | sha256sum -c --strict -
  stat -c '%U:%G %a %h %s %n' "$B"
  ;;
esac
echo "teardown_fc2_stage_${WHAT}_done"
