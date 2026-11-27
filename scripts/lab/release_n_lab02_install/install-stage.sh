# lab02 QGA payload (mutating, one send per WHAT): stage the release-N install tool's
# directory or the empty ticket target inside it. Prepend:
#   TOOL8=<first 8 hex of the pinned release_n_lab02_install.py SHA-256>  DAY=<YYYYMMDD>
#   WHAT=dir      creates root 0700 /opt/agents-cloud-lab/release-n-install-$TOOL8-$DAY
#   WHAT=ticket   creates the empty root 0600 file node.ticket inside it (send only
#                 right before the enrollment ticket is uploaded into it)
# Refuses (exit 2, nothing created) if the target exists.
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${TOOL8-} =~ ^[0-9a-f]{8}$ ]] || refuse 'TOOL8 must be prepended as 8 lowercase hex digits'
[[ ${DAY-} =~ ^20[0-9]{6}$ ]] || refuse 'DAY must be prepended as YYYYMMDD'
case "${WHAT-}" in dir|ticket) ;; *) refuse 'WHAT must be prepended as dir or ticket' ;; esac
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
S=/opt/agents-cloud-lab/release-n-install-$TOOL8-$DAY
set -e
umask 077
if [ "$WHAT" = dir ]; then
  [ -e "$S" ] || [ -L "$S" ] && refuse "$S already exists"
  mkdir -m 0700 "$S"
  stat -c '%U:%G %a %n' "$S"
else
  [ -d "$S" ] && [ ! -L "$S" ] && [ "$(stat -c '%u:%a' "$S")" = 0:700 ] || refuse "$S is not the root 0700 tool directory"
  [ -e "$S/node.ticket" ] || [ -L "$S/node.ticket" ] && refuse "$S/node.ticket already exists"
  install -m 0600 -o root -g root /dev/null "$S/node.ticket"
  stat -c '%U:%G %a %s %n' "$S/node.ticket"
fi
echo "install_stage_${WHAT}_created"
