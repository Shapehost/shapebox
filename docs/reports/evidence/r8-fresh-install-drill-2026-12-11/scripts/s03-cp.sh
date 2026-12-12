set -u
. /root/drill/lib.sh
echo "## step 3 control plane $(date -u +%FT%TZ)"
psql --version
cd /root/release
echo "## sysusers (absolute path)"
systemd-sysusers /root/release/share/sysusers.d/shapebox-control-plane.conf; echo rc=$?
id shapebox-cp
getent passwd shapebox-cp
install -d -o root -g root -m 0755 /opt/shapebox/bin
install -o root -g root -m 0755 bin/control-plane bin/control-plane-recovery bin/shapebox /opt/shapebox/bin/
echo "## postgres roles (role split, passwords generated, never printed)"
umask 077
install -d -m 0700 /root/shapebox
OWNER_PW=$(openssl rand -hex 24); CP_PW=$(openssl rand -hex 24)
sudo -u postgres psql -X -q -v ON_ERROR_STOP=1 <<SQL
CREATE ROLE shapebox_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '$OWNER_PW';
CREATE ROLE shapebox_cp LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '$CP_PW';
CREATE DATABASE shapebox TEMPLATE template0 ENCODING 'UTF8' OWNER shapebox_owner;
SQL
echo psql-rc=$?
sudo -u postgres psql -XAtc "select rolname from pg_roles where rolname like 'shapebox%' order by 1"
sudo -u postgres psql -XAtc "select datname, pg_get_userbyid(datdba) from pg_database where datname='shapebox'"
install -d -o root -g shapebox-cp -m 0750 /etc/shapebox
install -d -o shapebox-cp -g shapebox-cp -m 0700 /etc/shapebox/private
printf 'postgres://shapebox_cp:%s@127.0.0.1:5432/shapebox?sslmode=disable\n' "$CP_PW" > /etc/shapebox/private/database-url
chown shapebox-cp:shapebox-cp /etc/shapebox/private/database-url; chmod 0600 /etc/shapebox/private/database-url
printf 'postgres://shapebox_owner:%s@127.0.0.1:5432/shapebox?sslmode=disable\n' "$OWNER_PW" > /root/shapebox/migration-database-url
chmod 0600 /root/shapebox/migration-database-url
unset OWNER_PW CP_PW
echo "## server TLS (separate root-only CA, 127.0.0.1 leaf)"
install -d -m 0700 /root/drill-server-ca; cd /root/drill-server-ca
openssl req -x509 -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca-key.pem -out ca.pem -days 30 -subj '/CN=Shapebox drill server CA' -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' 2>/dev/null
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout server-key.pem -out server.csr -subj '/CN=127.0.0.1' 2>/dev/null
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n' > server.ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca-key.pem -set_serial 0x$(openssl rand -hex 16) -days 30 -sha256 -extfile server.ext -out server.pem 2>/dev/null
openssl verify -CAfile ca.pem server.pem
install -o shapebox-cp -g shapebox-cp -m 0600 server.pem /etc/shapebox/private/server.pem
install -o shapebox-cp -g shapebox-cp -m 0600 server-key.pem /etc/shapebox/private/server-key.pem
rm -f server-key.pem
install -o root -g root -m 0644 ca.pem /etc/shapebox/server-ca.pem
cd /root/release
echo "## node-ca-init (as shapebox-cp)"
sudo -u shapebox-cp /opt/shapebox/bin/shapebox node-ca-init --directory /etc/shapebox/private/node-ca; echo rc=$?
openssl x509 -in /etc/shapebox/private/node-ca/ca.pem -noout -subject -enddate
install -o root -g root -m 0644 /etc/shapebox/private/node-ca/ca.pem /etc/shapebox/node-ca.pem
echo "## execution-key-init (as shapebox-cp)"
sudo -u shapebox-cp /opt/shapebox/bin/shapebox execution-key-init --key-file /etc/shapebox/private/execution.key > /root/drill/execution-key.json; echo rc=$?
python3 -c 'import json; d=json.load(open("/root/drill/execution-key.json")); print("public_key", len(d["public_key"]), "chars; key_id", d["key_id"][:12])'
cat > /etc/shapebox/control-plane.json <<JSON
{
  "listen": "127.0.0.1:18443",
  "external_origin": "https://127.0.0.1:18443",
  "database_url_file": "/etc/shapebox/private/database-url",
  "database_runtime_role": "shapebox_cp",
  "migration_database_url_file": "/root/shapebox/migration-database-url",
  "tls_cert_file": "/etc/shapebox/private/server.pem",
  "tls_key_file": "/etc/shapebox/private/server-key.pem",
  "node_ca_cert_file": "/etc/shapebox/private/node-ca/ca.pem",
  "node_ca_key_file": "/etc/shapebox/private/node-ca/ca-key.pem",
  "execution_signing_key_file": "/etc/shapebox/private/execution.key",
  "metrics": {"listen": "127.0.0.1:9464"}
}
JSON
chown root:shapebox-cp /etc/shapebox/control-plane.json; chmod 0640 /etc/shapebox/control-plane.json
echo "## db migrate"
/opt/shapebox/bin/shapebox db migrate --config /etc/shapebox/control-plane.json; echo rc=$?
echo "## unit"
install -o root -g root -m 0644 share/systemd/shapebox-control-plane.service /etc/systemd/system/
systemd-analyze verify /etc/systemd/system/shapebox-control-plane.service; echo verify-rc=$?
install -d -m 0755 /etc/systemd/system/shapebox-control-plane.service.d
printf '[Service]\nEnvironment=SHAPEBOX_LOG_FORMAT=json\n' > /etc/systemd/system/shapebox-control-plane.service.d/log-format.conf
systemctl daemon-reload
systemctl enable --now shapebox-control-plane.service
sleep 4
systemctl show -p Description -p User -p ActiveState -p NRestarts shapebox-control-plane.service
journalctl -u shapebox-control-plane.service -b --no-pager -o cat | head -20 | cut -c1-300
echo "## metrics"
curl -s http://127.0.0.1:9464/metrics | grep -c '^shapebox_'
curl -s http://127.0.0.1:9464/metrics | grep -ciE 'agents[-_ ]?cloud'
curl -s --cacert /etc/shapebox/server-ca.pem https://127.0.0.1:18443/healthz; echo
