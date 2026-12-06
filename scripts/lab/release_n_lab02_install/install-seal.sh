# lab02 QGA payload (one send, after upload.py placed the files): make the uploaded
# release-N install tool and the forwarding public key root-owned read-only (0400) and
# check the tool hash. Prepend:
#   TOOL8=<8 hex>  DAY=<YYYYMMDD>  TOOL_SHA=<full 64 hex pin; must start with TOOL8>
# The directory must hold exactly release_n_lab02_install.py and rn-forward.pub (and,
# optionally, test_release_n_lab02_install.py); anything else refuses.
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${TOOL8-} =~ ^[0-9a-f]{8}$ ]] || refuse 'TOOL8 must be prepended as 8 lowercase hex digits'
[[ ${DAY-} =~ ^20[0-9]{6}$ ]] || refuse 'DAY must be prepended as YYYYMMDD'
[[ ${TOOL_SHA-} =~ ^[0-9a-f]{64}$ ]] || refuse 'TOOL_SHA must be prepended as 64 lowercase hex digits'
[ "${TOOL_SHA:0:8}" = "$TOOL8" ] || refuse 'TOOL_SHA must start with TOOL8'
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
S=/opt/agents-cloud-lab/release-n-install-$TOOL8-$DAY
[ -d "$S" ] && [ ! -L "$S" ] && [ "$(stat -c '%u:%a' "$S")" = 0:700 ] || refuse "$S is not the root 0700 tool directory"
shopt -s dotglob nullglob
for f in "$S"/*; do
  case "${f##*/}" in release_n_lab02_install.py|rn-forward.pub|test_release_n_lab02_install.py) ;; *) refuse "unexpected file ${f##*/}" ;; esac
  [ -f "$f" ] && [ ! -L "$f" ] && [ "$(stat -c %h "$f")" = 1 ] || refuse "${f##*/} is not a single-link regular file"
done
shopt -u dotglob nullglob
[ -f "$S/release_n_lab02_install.py" ] && [ -f "$S/rn-forward.pub" ] || refuse 'tool or public key missing'
set -e
chown root:root "$S"/*
chmod 0400 "$S"/*
echo "$TOOL_SHA  $S/release_n_lab02_install.py" | sha256sum -c --strict -
ls -la "$S"
sha256sum "$S"/*
echo install_tool_sealed
