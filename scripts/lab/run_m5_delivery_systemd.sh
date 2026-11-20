#!/bin/bash
# Mac/Linux-host runner for scripts/lab/test_m5_delivery_systemd.py: the real-systemd
# qualification of the M5 delivery and handoff payloads (G7). Never touches a lab
# host. Usage, from a clean checkout:
#   [M5_SYSTEMD_IMAGE=debian:trixie|ubuntu:24.04] scripts/lab/run_m5_delivery_systemd.sh <new evidence directory>
# debian:trixie (default) has systemd 257; ubuntu:24.04 has 255, lab02's major.
# 1. builds the fake node-agent twice (revisions A and B) in golang:1.27.3 from the
#    streamed `git ls-files` source (no bind mount) and checks the unit goldens
#    against the installer (TestM5DeliveryUnitGoldensAreInstallerOutput);
# 2. starts one owned, privileged container of that image (systemd as PID 1,
#    private cgroup namespace, tmpfs /run, hostname agents-cloud-m0-02, 2600 MiB),
#    installs systemd and python3, then disconnects its network;
# 3. streams the same source and the fakes into /opt and runs the test, plus the
#    older real-systemd tests of the handoff and the ordinary recovery wrapper;
# 4. removes the container (trap) and checks it is gone.
# Evidence (logs and the fakes' digests) goes to the new evidence directory.
set -euo pipefail
[ $# = 1 ] || { echo 'usage: run_m5_delivery_systemd.sh <new evidence directory>'; exit 2; }
E=$1
IMAGE=${M5_SYSTEMD_IMAGE:-debian:trixie}
case "$IMAGE" in debian:trixie) MAJOR=257 ;; ubuntu:24.04) MAJOR=255 ;; *) echo 'M5_SYSTEMD_IMAGE must be debian:trixie or ubuntu:24.04'; exit 2 ;; esac
case "$E" in /*) ;; *) echo 'evidence directory must be absolute'; exit 2 ;; esac
[ ! -e "$E" ] || { echo "$E exists"; exit 2; }
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
mkdir -m 0700 "$E"
NAME=agents-cloud-m5-delivery-systemd-$$
case "$(uname -m)" in arm64|aarch64) ARCH=arm64 ;; *) ARCH=amd64 ;; esac
source_tar() { git ls-files -z -co --exclude-standard | COPYFILE_DISABLE=1 tar --null -T - -cf -; }
echo "source_head=$(git rev-parse HEAD) dirty=$(git status --porcelain | wc -l | tr -d ' ') image=$IMAGE" | tee "$E/source.txt"

echo '== build fakes and check unit goldens'
source_tar | docker run -i --rm --memory 2600m golang:1.27.3 bash -c '
set -e; mkdir -p /src && cd /src && tar xf - 2>/dev/null
go test -count=1 -run TestM5DeliveryUnitGoldensAreInstallerOutput ./internal/serviceinstall >&2
mkdir /out
for r in A B; do
  CGO_ENABLED=0 GOARCH='"$ARCH"' go build -trimpath -buildvcs=false -ldflags "-buildid= -X main.revision=$r" \
    -o /out/node-agent-$r ./scripts/lab/testdata/m5_fake_node_agent >&2
done
stub() { d=$(mktemp -d); cp "$1" "$d/main.go"; (cd "$d" && CGO_ENABLED=0 GOARCH='"$ARCH"' GO111MODULE=off go build -trimpath -ldflags "-X main.revision=$3" -o "/out/$2" .) >&2; }
stub scripts/lab/ordinary_recovery_delivery_stub.go.txt recovery-stub stub
stub scripts/lab/checkpoint_transition_handoff_stub_test.go.txt handoff-source source
stub scripts/lab/checkpoint_transition_handoff_stub_test.go.txt handoff-target target
tar -C /out -cf - .' > "$E/fakes.tar" 2> "$E/build.log" || { cat "$E/build.log"; exit 1; }
tar -tf "$E/fakes.tar" | tee "$E/fakes.list"

cleanup() { docker rm -f "$NAME" > /dev/null 2>&1 || true; }
trap cleanup EXIT
echo "== start $NAME"
docker run -d --name "$NAME" --privileged --cgroupns=private --tmpfs /run:rw,exec,nosuid,mode=0755 --tmpfs /run/lock:rw,exec,nosuid,mode=0755 \
  --hostname agents-cloud-m0-02 --memory 2600m --pids-limit 1024 "$IMAGE" bash -c \
  'apt-get update -qq > /var/log/apt-setup.log 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq systemd dbus python3 procps >> /var/log/apt-setup.log 2>&1 && exec /lib/systemd/systemd' > "$E/container.id"
for _ in $(seq 1 180); do
  state=$(docker exec "$NAME" systemctl is-system-running 2>/dev/null || true)
  case "$state" in running|degraded) break ;; esac
  sleep 2
done
echo "system_state=$state" | tee -a "$E/source.txt"
case "$state" in running|degraded) ;; *) docker exec "$NAME" cat /var/log/apt-setup.log | tail -20; exit 1 ;; esac
docker network disconnect bridge "$NAME"
docker exec "$NAME" systemctl --version | head -1 | tee -a "$E/source.txt"
source_tar | docker exec -i "$NAME" bash -c 'mkdir -p /opt/src && tar -C /opt/src -xf - 2>/dev/null'
docker exec -i "$NAME" bash -c 'mkdir -p /opt/m5-fake /opt/x && tar -C /opt/x -xf - && install -m 0555 /opt/x/node-agent-A /opt/x/node-agent-B /opt/m5-fake/ && sha256sum /opt/m5-fake/node-agent-*' < "$E/fakes.tar" | tee "$E/fakes.sha256"
docker exec "$NAME" bash -c 'mkdir -p /opt/recovery-test /opt/handoff-test && install -m 0555 /opt/x/recovery-stub /opt/recovery-test/stub && install -m 0555 /opt/x/handoff-source /opt/handoff-test/source && install -m 0555 /opt/x/handoff-target /opt/handoff-test/target && install -m 0444 /opt/src/scripts/lab/checkpoint_transition_handoff.py /opt/handoff-test/'

rc=0
echo '== M5 payloads against real systemd'
docker exec -e AGENTS_M5_DELIVERY_SYSTEMD=isolated-local-systemd -e AGENTS_M5_SYSTEMD_MAJOR=$MAJOR -w /opt/src/scripts/lab "$NAME" \
  python3 -B -m unittest -v test_m5_delivery_systemd > "$E/m5-delivery-systemd.log" 2>&1 || rc=1
tail -40 "$E/m5-delivery-systemd.log"
echo '== older real-systemd wrapper tests (handoff, ordinary recovery) on the same systemd'
docker exec -e AGENTS_HANDOFF_TEST_CONTAINER=isolated-local-systemd -w /opt/src/scripts/lab "$NAME" \
  python3 -B -m unittest -v test_checkpoint_transition_handoff_systemd > "$E/handoff-systemd.log" 2>&1 || rc=1
tail -15 "$E/handoff-systemd.log"
docker exec -e AGENTS_STOPPED_DELIVERY_CONTAINER=isolated-local-systemd -w /opt/src/scripts/lab "$NAME" \
  python3 -B -m unittest -v test_ordinary_recovery_delivery_systemd > "$E/ordinary-systemd.log" 2>&1 || rc=1
tail -15 "$E/ordinary-systemd.log"
docker exec "$NAME" journalctl --no-pager -o short-monotonic > "$E/journal.log" 2>&1 || true
cleanup
docker inspect "$NAME" > /dev/null 2>&1 && { echo "container $NAME still present"; exit 1; }
echo "container_removed=$NAME"
echo "result_exit=$rc"
exit $rc
