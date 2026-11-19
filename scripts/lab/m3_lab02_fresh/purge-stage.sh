# lab02 QGA payload (one send per WHAT): stage the pinned purge tool for the archived
# secrets of the 19 November installation (H3′ = purge; docs/runbooks/m3-lab02-fresh-cycle.md,
# section "Purge archived secrets (H3′)"). Prepend:
#   WHAT=dirs     create root 0700 .../m3-purge-20261119 and its purge-r1/; refuses an
#                 existing stage, and refuses unless the teardown receipt exists
#   WHAT=binary   after upload.py: make purge-r1/lab-m3-purge root 0500 single-link and
#                 check its pin in this same call
set -u
refuse() { echo "refused: $*"; exit 2; }
case "${WHAT-}" in dirs|binary) ;; *) refuse 'WHAT must be prepended as dirs or binary' ;; esac
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
S=/opt/agents-cloud-lab/m3-purge-20261119
B=$S/purge-r1/lab-m3-purge
# The SHA-256 of the binary built from this tool's merge commit (two byte-identical builds).
PURGE_SHA='d92b38add1fad9a26535664e18f93391a1ade2678d10d4d84c3f90fabb28c245'
set -e
umask 077
case "$WHAT" in
dirs)
  [ -f /opt/agents-cloud-lab/m3-teardown-20261119/state/complete.json ] || refuse 'the 19 November teardown receipt is missing; the teardown has not completed'
  [ -e "$S" ] || [ -L "$S" ] && refuse "$S already exists"
  mkdir -m 0700 "$S" "$S/purge-r1"
  stat -c '%U:%G %a %n' "$S" "$S/purge-r1"
  ;;
binary)
  [[ $PURGE_SHA =~ ^[0-9a-f]{64}$ ]] || refuse 'purge binary pin is not filled in (pins PR after the merge)'
  [ -d "$S/purge-r1" ] && [ ! -L "$S/purge-r1" ] && [ "$(stat -c '%u %a' "$S/purge-r1")" = '0 700' ] || refuse 'purge-r1 is not the root 0700 binary directory (send WHAT=dirs first)'
  [ -f "$B" ] && [ ! -L "$B" ] && [ "$(stat -c %h "$B")" = 1 ] || refuse 'binary is not a single-link regular file'
  # Only the binary may be in its directory (names compared whole).
  shopt -s nullglob dotglob
  for p in "$S/purge-r1"/*; do
    [ "${p##*/}" = lab-m3-purge ] || refuse "purge-r1 holds ${p##*/}"
  done
  chown root:root "$B"
  chmod 0500 "$B"
  echo "$PURGE_SHA  $B" | sha256sum -c --strict -
  stat -c '%U:%G %a %h %s %n' "$B"
  ;;
esac
echo "purge_stage_${WHAT}_done"
