#!/bin/bash
# Execute inside the new guest through its UUID-pinned QEMU agent.
# stdin is a short-lived repository registration token; never a PAT.
set -euo pipefail
test "$(id -u)" = 0
test "$(hostname)" = agents-cloud-lab-1
test -e /var/lib/ci-bootstrap-ready
test ! -e /opt/actions-runner/.runner
test ! -e /dev/dri
test ! -e /dev/kfd
test ! -e /dev/kvm
test "$(nproc)" -eq 4
test "$(swapon --noheadings | wc -l)" -eq 0
IFS= read -r registration
install -d -o runner -g runner /opt/actions-runner /opt/hostedtoolcache
cd /opt/actions-runner
curl --fail --location --retry 3 -o /root/ci-runner.tar.gz \
  https://github.com/actions/runner/releases/download/v2.338.2/actions-runner-linux-x64-2.338.2.tar.gz
printf '%s  /root/ci-runner.tar.gz\n' baebf204307bac6193480852732f0aba2ae97b6c5597c244f4d5558390147c40 | sha256sum --check --status
tar -xzf /root/ci-runner.tar.gz
./bin/installdependencies.sh
chown -R runner:runner /opt/actions-runner
runuser -u runner -- ./config.sh --unattended --url https://github.com/ccycv/agents-cloud \
  --token "$registration" --name agents-cloud-lab-1 \
  --labels agents-cloud-cpu-pilot,agents-cloud-lab --work _work --disableupdate
unset registration
rm /root/ci-runner.tar.gz
cat > /etc/systemd/system/agents-cloud-runner.service <<'EOF'
[Unit]
Description=Agents Cloud isolated CPU runner
After=network-online.target docker.service
Wants=network-online.target
Requires=docker.service
[Service]
User=runner
Group=runner
SupplementaryGroups=docker
WorkingDirectory=/opt/actions-runner
Environment=RUNNER_TOOL_CACHE=/opt/hostedtoolcache
ExecStart=/opt/actions-runner/run.sh
Restart=always
RestartSec=10
KillSignal=SIGINT
TimeoutStopSec=300
PrivateDevices=yes
NoNewPrivileges=yes
TasksMax=2048
UMask=0022
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now agents-cloud-runner
