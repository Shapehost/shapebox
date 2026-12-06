# lab02 QGA payload (one send per WHAT): stage the pinned M5-H9 purge tool
# (lab-m5-purge) for the archived secrets of one completed r4 M5 teardown
# (docs/runbooks/m5-lab02-installed-transition.md, "M5-H9: purge of the
# archived secrets"). Prepend:
#   TEARDOWN=m-a  the M-A abandon teardown (anchors m5-20261120)
#   TEARDOWN=m-b  the M-B abandon teardown (anchors m5-20261122)
#   TEARDOWN=m-c  the M-C abandon teardown on r4's accept-loss route (anchors
#                 m5-20261127; no lab-fs)
#   TEARDOWN=m-d  the M-D abandon teardown (anchors m5-20261130)
#   TEARDOWN=w6   the W6 success-path teardown of the REV_S5 reinstall
#                 (anchors m5-20261204)
#   WHAT=dirs     create root 0700 .../m5-purge-<archive> and its purge-r1/;
#                 refuses an existing stage, and refuses unless the teardown
#                 receipt exists
#   WHAT=binary   after upload.py: make purge-r1/lab-m5-purge root 0500
#                 single-link and check its pin in this same call
set -u
refuse() { echo "refused: $*"; exit 2; }
case "${TEARDOWN-}" in
m-a) ARCHIVE=m5-20261120; TSTATE=/opt/agents-cloud-lab/m5-teardown-20261120/state ;;
m-b) ARCHIVE=m5-20261122; TSTATE=/opt/agents-cloud-lab/m5-teardown-20261122/state ;;
m-c) ARCHIVE=m5-20261127; TSTATE=/opt/agents-cloud-lab/m5-teardown-20261127/state ;;
m-d) ARCHIVE=m5-20261130; TSTATE=/opt/agents-cloud-lab/m5-teardown-20261130/state ;;
w6) ARCHIVE=m5-20261204; TSTATE=/opt/agents-cloud-lab/m5-teardown-20261204/state ;;
*) refuse 'TEARDOWN must be prepended as m-a, m-b, m-c, m-d or w6' ;;
esac
case "${WHAT-}" in dirs|binary) ;; *) refuse 'WHAT must be prepended as dirs or binary' ;; esac
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
S=/opt/agents-cloud-lab/m5-purge-$ARCHIVE
B=$S/purge-r1/lab-m5-purge
# The SHA-256 of lab-m5-purge built twice from this tool's merge commit.
PURGE_SHA='84ba2c5e52d8b13a4f581e9e324eb64df2d072aafb5130ac433409628b7711dc'
set -e
umask 077
case "$WHAT" in
dirs)
  [ -f "$TSTATE/complete.json" ] && [ ! -L "$TSTATE/complete.json" ] || refuse "the teardown receipt $TSTATE/complete.json is missing; the teardown has not completed"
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
    [ "${p##*/}" = lab-m5-purge ] || refuse "purge-r1 holds ${p##*/}"
  done
  chown root:root "$B"
  chmod 0500 "$B"
  echo "$PURGE_SHA  $B" | sha256sum -c --strict -
  stat -c '%U:%G %a %h %s %n' "$B"
  ;;
esac
echo "purge_stage_${WHAT}_done"
