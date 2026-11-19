# lab02 QGA payload (read-only): print one installation file for the operator. Prepend:
#   WHAT=server-ca         the public server CA (/etc/agents-cloud/server-ca.pem)
#   WHAT=bootstrap-token   the one-time bootstrap token. SECRET: send it with a qga.py
#                          evidence directory inside the 0700 INSTALL_DIR/private,
#                          copy output.txt to a new 0600 token file, then delete
#                          that evidence directory. Never print or commit it.
set -u
refuse() { echo "refused: $*"; exit 2; }
case "${WHAT-}" in
  server-ca) F=/etc/agents-cloud/server-ca.pem ;;
  bootstrap-token) F=/etc/agents-cloud/private/bootstrap.token ;;
  *) refuse 'WHAT must be prepended as server-ca or bootstrap-token' ;;
esac
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
[ -f "$F" ] && [ ! -L "$F" ] || refuse "$F missing"
cat "$F"
