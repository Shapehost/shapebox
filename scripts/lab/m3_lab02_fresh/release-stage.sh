# lab02 QGA payload (mutating, one send): create the root 0700 delivery directory
# for a signed lab release. Prepend, as the first lines of the sent payload:
#   REL=<first 8 hex of the release source commit>
#   DAY=<YYYYMMDD of the build>
# Creates /opt/agents-cloud-lab/release-m3-$REL-$DAY/{dist,trust,tools}; refuses
# (exit 2, nothing created) if the directory exists. See
# docs/runbooks/m3-lab02-fresh-cycle.md (phase C).
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${REL-} =~ ^[0-9a-f]{8}$ ]] || refuse 'REL must be prepended as 8 lowercase hex digits'
[[ ${DAY-} =~ ^20[0-9]{6}$ ]] || refuse 'DAY must be prepended as YYYYMMDD'
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
D=/opt/agents-cloud-lab/release-m3-$REL-$DAY
[ -e "$D" ] || [ -L "$D" ] && refuse "$D already exists"
set -e
umask 077
mkdir -m 0700 "$D"
mkdir -m 0700 "$D/dist" "$D/trust" "$D/tools"
stat -c '%U:%G %a %n' "$D" "$D/dist" "$D/trust" "$D/tools"
echo release_stage_created
