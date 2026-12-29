#!/bin/bash
# Execute inside the new guest through its UUID-pinned QEMU agent.
# stdin is a short-lived repository registration token; never a PAT.
set -euo pipefail
test "$(id -u)" = 0
test "$(hostname)" = agents-cloud-lab-1
test -e /var/lib/ci-bootstrap-ready
test ! -e /dev/dri
test ! -e /dev/kfd
test ! -e /dev/kvm
test "$(nproc)" -eq 4
test "$(swapon --noheadings | wc -l)" -eq 0
IFS= read -r registration
test -n "$registration"

# Fresh guest only. Refuse existing paths, including dangling symlinks. Keep
# the application root-owned until extraction and dependency setup complete.
mkdir -m 0755 /opt/actions-runner
mkdir -m 0755 /opt/hostedtoolcache
chown runner:runner /opt/hostedtoolcache

# The persistent runner alternates root container and unprivileged host jobs.
# Keep both hooks outside the runner-writable application and work directories.
hooks=/usr/local/lib/shapebox-ci
mkdir -m 0755 "$hooks"
cat > "$hooks/restore-owner.sh" <<'HOOK'
#!/bin/bash
set -euo pipefail
exec /usr/bin/timeout --kill-after=5s 115s /usr/bin/python3 -IB /usr/local/lib/shapebox-ci/restore-owner.py
HOOK
cat > "$hooks/restore-owner.py" <<'PY'
import os
import pwd
import signal
import stat
import subprocess
import sys
from contextlib import ExitStack, contextmanager
from pathlib import Path

IMAGE = "golang:1.27.3@sha256:e519d3b0a5b285e5aa53ab9eef02bc6bbb9cb04608389b743a136a9ce75f0d1e"
DOCKER = ["/usr/bin/docker", "--host=unix:///var/run/docker.sock"]
CHECKOUT = "/opt/actions-runner/_work/shapebox/shapebox"
DIRECTORY = os.O_DIRECTORY | os.O_NOFOLLOW
MAX_ENTRIES = 100_000


def require(ok):
    if not ok:
        raise ValueError("unsafe workspace")


@contextmanager
def opened(name, flags, parent=None):
    fd = os.open(name, flags, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


def mount_id(fd):
    with open(f"/proc/self/fdinfo/{fd}", "rb") as info:
        for line in info:
            if line.startswith(b"mnt_id:"):
                return int(line.split()[1])
    raise ValueError("missing mount identity")


def launch(uid, gid):
    # Pin every component without following links. The first job may have no
    # checkout yet. Keep the final descriptor open until the worker has exited.
    with ExitStack() as stack:
        fd = stack.enter_context(opened("/", os.O_PATH | DIRECTORY))
        mount = mount_id(fd)
        for component in CHECKOUT.split("/")[1:]:
            try:
                fd = stack.enter_context(opened(component, os.O_PATH | DIRECTORY, fd))
            except FileNotFoundError:
                return
            require(mount_id(fd) == mount and os.fstat(fd).st_uid in (0, uid))
        with open("/proc/self/mountinfo", "rb") as mounts:
            prefix = os.fsencode(CHECKOUT) + b"/"
            require(not any(line.split()[4].startswith(prefix) for line in mounts))
        checkout = os.fstat(fd)
        subprocess.run(DOCKER + [
            "run", "--rm", "--init", "--interactive", "--pull=never",
            "--network=none", "--read-only", "--security-opt=no-new-privileges",
            "--cap-drop=ALL", "--cap-add=CHOWN", "--cap-add=DAC_READ_SEARCH",
            "--memory=64m", "--memory-swap=64m", "--pids-limit=64", "--cpus=1",
            "--mount", f"type=bind,src={CHECKOUT},dst=/checkout,bind-recursive=disabled",
            "--entrypoint=/usr/bin/python3", IMAGE, "-IB", "-",
            str(uid), str(gid), str(checkout.st_dev), str(checkout.st_ino),
        ], check=True, input=Path(__file__).read_bytes(),
            env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent"})


def host():
    runner = pwd.getpwnam("runner")
    require(os.uname().nodename == "agents-cloud-lab-1")
    require(os.environ.get("GITHUB_REPOSITORY", "").lower() == "shapehost/shapebox")
    require(runner.pw_uid > 0 and runner.pw_gid > 0)
    require((os.geteuid(), os.getegid()) == (runner.pw_uid, runner.pw_gid))
    launch(runner.pw_uid, runner.pw_gid)


def repair(uid, gid, device, inode):
    # Run inside the guest's private container. The bind must still be the
    # checkout pinned by the host. Preflight the tree before changing it, then
    # repeat all checks as each pinned file or directory is repaired.
    with opened("/checkout", os.O_RDONLY | DIRECTORY) as root:
        checkout = os.fstat(root)
        require((checkout.st_dev, checkout.st_ino) == (device, inode))
        mount = mount_id(root)

        def visit(fd, depth):
            nonlocal remaining
            remaining -= 1
            require(remaining >= 0 and depth <= 64 and mount_id(fd) == mount)
            info = os.fstat(fd)
            if stat.S_ISLNK(info.st_mode):
                return
            if stat.S_ISDIR(info.st_mode):
                with os.scandir(fd) as entries:
                    for entry in entries:
                        with opened(entry.name, os.O_PATH | os.O_NOFOLLOW, fd) as child:
                            if stat.S_ISDIR(os.fstat(child).st_mode):
                                with opened(".", os.O_RDONLY | DIRECTORY, child) as directory:
                                    visit(directory, depth + 1)
                            else:
                                visit(child, depth + 1)
            else:
                require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
            if apply and info.st_uid == 0:
                # Only the kernel's reference to our open descriptor is used,
                # never a second lookup of a job-controlled file name.
                with opened(f"/proc/self/fd/{fd}", os.O_RDONLY | os.O_NONBLOCK) as target:
                    current = os.fstat(target)
                    require(os.path.samestat(info, current) and current.st_uid == 0)
                    require(stat.S_ISDIR(current.st_mode) or current.st_nlink == 1)
                    os.fchown(target, uid, gid)

        for apply in (False, True):
            remaining = MAX_ENTRIES
            visit(root, 0)


if __name__ == "__main__":
    try:
        if sys.argv[0] == "-":
            signal.alarm(90)
            repair(*map(int, sys.argv[1:]))
        elif sys.argv[1:] == ["--prepare"] and os.geteuid() == 0:
            subprocess.run(DOCKER + ["pull", IMAGE], check=True, stdin=subprocess.DEVNULL)
        else:
            host()
    except (OSError, ValueError, subprocess.CalledProcessError):
        sys.exit("Shapebox lab workspace ownership repair failed")
PY
chmod 0755 "$hooks/restore-owner.sh"
chmod 0644 "$hooks/restore-owner.py"
/usr/bin/python3 -IB "$hooks/restore-owner.py" --prepare

cd /opt/actions-runner
curl --fail --location --retry 3 -o /root/ci-runner.tar.gz \
  https://github.com/actions/runner/releases/download/v2.338.2/actions-runner-linux-x64-2.338.2.tar.gz
printf '%s  /root/ci-runner.tar.gz\n' baebf204307bac6193480852732f0aba2ae97b6c5597c244f4d5558390147c40 | sha256sum --check --status
tar -xzf /root/ci-runner.tar.gz
./bin/installdependencies.sh
chown -R runner:runner /opt/actions-runner
runuser -u runner -- ./config.sh --unattended --url https://github.com/Shapehost/shapebox \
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
Environment=ACTIONS_RUNNER_HOOK_JOB_STARTED=/usr/local/lib/shapebox-ci/restore-owner.sh
Environment=ACTIONS_RUNNER_HOOK_JOB_COMPLETED=/usr/local/lib/shapebox-ci/restore-owner.sh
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
