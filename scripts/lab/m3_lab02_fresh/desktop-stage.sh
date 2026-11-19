# lab02 QGA payload (mutating, one send): create the root 0700 directory that the
# desktop builder and normalizer are uploaded into. Prepend:
#   REL=<8 hex of the release source commit>  DAY=<YYYYMMDD>
# Creates /opt/agents-cloud-lab/desktop-build-$REL-$DAY; refuses (exit 2) if it
# exists. See docs/runbooks/m3-lab02-fresh-cycle.md (phase C).
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${REL-} =~ ^[0-9a-f]{8}$ ]] || refuse 'REL must be prepended as 8 lowercase hex digits'
[[ ${DAY-} =~ ^20[0-9]{6}$ ]] || refuse 'DAY must be prepended as YYYYMMDD'
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
S=/opt/agents-cloud-lab/desktop-build-$REL-$DAY
[ -e "$S" ] || [ -L "$S" ] && refuse "$S already exists"
set -e
umask 077
mkdir -m 0700 "$S"
stat -c '%U:%G %a %n' "$S"
echo desktop_stage_created
