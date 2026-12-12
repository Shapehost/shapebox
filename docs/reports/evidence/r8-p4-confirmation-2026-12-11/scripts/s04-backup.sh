set -u
. /root/drill/lib.sh
echo "## step 4 scheduled backup $(date -u +%FT%TZ)"
umask 077
VPW=$(openssl rand -hex 24)
sudo -u postgres psql -X -q -v ON_ERROR_STOP=1 -c "CREATE ROLE shapebox_backup_verify LOGIN NOSUPERUSER CREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '$VPW'"; echo role-rc=$?
install -o shapebox-cp -g shapebox-cp -m 0600 /dev/null /etc/shapebox/backup-verify.url
printf 'postgres://shapebox_backup_verify:%s@127.0.0.1:5432/postgres?sslmode=disable\n' "$VPW" > /etc/shapebox/backup-verify.url
unset VPW
/opt/shapebox/bin/control-plane-recovery generate-wrapping-key --output /etc/shapebox/backup.key; echo generate-wrapping-key rc=$?
chown shapebox-cp:shapebox-cp /etc/shapebox/backup.key
install -d -m 0755 /usr/local/libexec
cat > /usr/local/libexec/shapebox-backup-offsite <<'H'
#!/bin/sh
env | cut -d= -f1 | sort > /var/lib/shapebox-backup-metrics/offsite-env-names.txt
H
chmod 0755 /usr/local/libexec/shapebox-backup-offsite
cat > /etc/shapebox/backup.json <<'J'
{
  "version": 1,
  "server_config": "/etc/shapebox/control-plane.json",
  "backup_root": "/var/lib/shapebox-backup",
  "postgres_bin": "/usr/lib/postgresql/16/bin",
  "verify_database_url_file": "/etc/shapebox/backup-verify.url",
  "encryption_key_file": "/etc/shapebox/backup.key",
  "metrics_textfile": "/var/lib/shapebox-backup-metrics/shapebox_backup.prom",
  "timeout": "1h",
  "retention": {"daily": 7, "weekly": 4, "max_total_bytes": 53687091200, "max_deletions_per_run": 16, "keep_failed_attempts": 2},
  "offsite": {"command": "/usr/local/libexec/shapebox-backup-offsite", "timeout": "30m"}
}
J
chmod 0644 /etc/shapebox/backup.json
cd /root/release
install -m 0644 share/systemd/shapebox-control-plane-backup.service /etc/systemd/system/
install -m 0644 share/systemd/shapebox-control-plane-backup.timer /etc/systemd/system/
install -d -o shapebox-cp -g shapebox-cp -m 0755 /var/lib/shapebox-backup-metrics
systemctl daemon-reload
systemctl enable --now shapebox-control-plane-backup.timer
systemctl start shapebox-control-plane-backup.service; echo backup start rc=$?
journalctl -u shapebox-control-plane-backup.service -n 50 --no-pager -o cat | grep -v '^ \|^{\|^}' | cut -c1-200
sudo -u shapebox-cp cat /var/lib/shapebox-backup/status.json | python3 -c 'import json,sys; s=json.load(sys.stdin); print(json.dumps({k: s[k] for k in ("format","success","backup","encrypted","offsite")}))'
ls /var/lib/shapebox-backup-metrics/
sudo -u shapebox-cp ls /var/lib/shapebox-backup/
tr '\n' ' ' < /var/lib/shapebox-backup-metrics/offsite-env-names.txt; echo
echo "## old_names (must be empty):"
grep -rIihE 'agents[-_ ]?cloud' /var/lib/shapebox-backup /var/lib/shapebox-backup-metrics | old_names
echo "## raw old-name strings (frozen tags expected):"
grep -rIiohE 'agents[-_ ]?cloud[A-Za-z0-9/_-]*' /var/lib/shapebox-backup /var/lib/shapebox-backup-metrics | sort | uniq -c
systemctl list-timers shapebox-control-plane-backup.timer --no-pager | head -2
