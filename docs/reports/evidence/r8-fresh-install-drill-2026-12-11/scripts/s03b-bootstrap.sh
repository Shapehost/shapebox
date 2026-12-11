set -u
echo "## bootstrap $(date -u +%FT%TZ)"
sudo -u shapebox-cp /opt/shapebox/bin/shapebox bootstrap --config /etc/shapebox/control-plane.json --token-file /etc/shapebox/private/bootstrap.token --ttl 15m; echo bootstrap rc=$?
install -d -m 0700 /root/drill-admin
umask 077
openssl rand -hex 20 > /root/drill-admin/password
python3 - <<'PY'
import json, ssl, urllib.request
token = open('/etc/shapebox/private/bootstrap.token').read().strip()
pw = open('/root/drill-admin/password').read().strip()
body = json.dumps({'token': token, 'email': 'admin@drill.example', 'password': pw, 'project': 'drill'}).encode()
req = urllib.request.Request('https://127.0.0.1:18443/v1/bootstrap', data=body, method='POST',
      headers={'Content-Type': 'application/json', 'Origin': 'https://127.0.0.1:18443'})
ctx = ssl.create_default_context(cafile='/etc/shapebox/server-ca.pem')
with urllib.request.urlopen(req, context=ctx) as r:
    d = json.load(r)
    print('bootstrap redeem', r.status, 'user', d.get('user', {}).get('email'), 'admin', d.get('user', {}).get('platform_admin'))
PY
echo "## remove the redeemed token file"
rm -f /etc/shapebox/private/bootstrap.token
cat > /root/drill/conn.sh <<'C'
connection=(--origin https://127.0.0.1:18443 --ca-file /etc/shapebox/server-ca.pem --state-dir /root/drill-admin/state)
sb() { /opt/shapebox/bin/shapebox "$@"; }
C
. /root/drill/conn.sh
install -d -m 0700 /root/drill-admin/state
sb user login "${connection[@]}" --email admin@drill.example --password-stdin < /root/drill-admin/password; echo login rc=$?
sb user projects "${connection[@]}"
