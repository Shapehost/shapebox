# lab02 QGA payload (mutating, one send): create the root 0700 directory that the
# minimal Linux builder and its four sibling inputs are uploaded into (M5 runbook
# B.3, window W1). Prepend:
#   REL=<8 hex of REV_S>  DAY=<YYYYMMDD>   (the release-stage.sh values of release A)
# Creates /opt/agents-cloud-lab/linux-build-$REL-$DAY; refuses (exit 2) if it
# exists. See docs/runbooks/m5-lab02-installed-transition.md (B.3).
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${REL-} =~ ^[0-9a-f]{8}$ ]] || refuse 'REL must be prepended as 8 lowercase hex digits'
[[ ${DAY-} =~ ^20[0-9]{6}$ ]] || refuse 'DAY must be prepended as YYYYMMDD'
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
S=/opt/agents-cloud-lab/linux-build-$REL-$DAY
{ [ -e "$S" ] || [ -L "$S" ]; } && refuse "$S already exists"
set -e
umask 077
mkdir -m 0700 "$S"
stat -c '%U:%G %a %n' "$S"
echo minimal_stage_created
