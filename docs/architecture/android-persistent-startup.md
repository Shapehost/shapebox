# Persistent Android startup candidate

This increment adds the actual startup path for the typed readiness profile.
It remains an unqualified candidate until the lab verifies boot, networking,
rendering, cold reuse and managed checkpoint recovery.

The builder's explicit `--persistent-android` option requires the pinned offline
ReDroid archive. Default historical smoke mode is unchanged. The new mode installs
an Android profile and enables two guest services: a loopback ADB server and a
one-shot startup service invoking the same pinned guest-agent binary with
`--android-startup`. The ordinary vsock service runs concurrently with typed
Android observation enabled, so failed startup remains visible as an incomplete
readiness stage rather than Linux-ready being promoted to Android-ready.

Startup verifies the fixed two-disk layout and canonical data-backed directories,
Docker overlay2/data-root, pinned image identity and exact existing container
configuration. It imports the verified archive only if that image is absent;
there is no image pull. It creates only `agents-cloud-android`, using a private
bridge namespace, exact 127.0.0.1:5555 publication, one `/data/android:/data` bind,
fixed software-display arguments and bounded logs. Docker automatic restart is
disabled: each guest boot runs validation before starting the retained container.
A mismatched container is never removed, recreated or repaired. Lost create/start
responses retain their effects for exact inspection on retry.

Docker's userland proxy is explicitly enabled because readiness requires an
observed loopback listener, not just a NAT rule. IPv4/IPv6 guest INPUT drops protect
5037 and 5555 from non-loopback ingress; a Docker forwarding rule also blocks
non-loopback forwarding to 5555. These are guest rules, never host firewall rules.
This dedicated Android profile reserves TCP5555 across guest container forwarding;
the conservative rule also denies direct routed access to Android, and can affect
another container using5555 if a user later installs one. It does not create, stop
or delete other containers. A narrower policy needs exact destination fencing
before Android starts; matching only the original loopback publication would miss
direct container-IP access.
The startup process connects the fixed loopback ADB endpoint after container start;
boot_completed, Binder and decoded rendering remain separate readiness checks.

Docker, containerd, Android user data and ADB keys reside under `/data/runtime` or
`/data/android`; containerd runtime state is volatile `/run/containerd`. The
profile fixes `/dev/vda` root and `/dev/vdb` data. Android may own its persistent
data directory as UID1000; backing paths cannot be symlinks or foreign devices.
Guest services use bounded startup deadlines and preserve failed state for review.
The builder never runs Docker or imports the image on the outer host.

## Inputs for root's separate candidate verification

Root independently verified these existing assets; authoring did not download or
change them:

- `/var/lib/agents-cloud/artifacts/vmlinux-6.1.167-android-nft-candidate`,
  44,594,720 bytes, SHA256 `19d685f5d909939b8ece6716b460847dff755c10bd1d70068169d4a54df56f5f`.
- `/var/lib/agents-cloud/android-imports/redroid14-xdD3tSBc/redroid14.tar`,
  2,097,311,744 bytes, SHA256 `caf4bce414d1cc0f9228a4fbfc29c0ddef6df483d5a2d5d0909b01d1cc1f78c8`.
- A newly built static Linux amd64 guest-agent from the reviewed source, distinct
  from the active Linux/network bundles.

The builder still requires its documented signed Ubuntu/package inputs, build
tools, 24GiB free data space and 6GiB available RAM. Existing Android archive/kernel
availability does not imply that all package/bootstrap inputs are cached.

Root's reviewed build command, only inside the isolated lab:

```sh
bash scripts/lab/build-android-rootfs.sh --persistent-android \
  /absolute/new/pinned/guest-agent \
  /var/lib/agents-cloud/android-imports/redroid14-xdD3tSBc/redroid14.tar \
  caf4bce414d1cc0f9228a4fbfc29c0ddef6df483d5a2d5d0909b01d1cc1f78c8
```

Use the pinned Android kernel with `psi=1` and the qualified Firecracker shutdown
boot arguments; preserve historical images. Verify fresh startup, strict listeners
and guest denial rules, complete readiness, same-container cold reuse and app data.
Only then proceed to managed two-cycle and exact100 Android acceptance. No template
promotion, app compatibility, scrcpy viewing or M0-10/M6 completion is claimed here.

## Source validation

Exact source `2ece016adc249d35d27d881d4eba109808704c46` passed separate review
within the dedicated guest/reserved-port scope above. Native startup race tests
passed in1.317 seconds; guest protocol race tests passed in1.517 seconds. Linux
amd64 vet/build, static ARM64 test compilation, builder `bash -n` and diff checks
passed. Root ran all four startup contract suites in an isolated Linux container:
fresh/exact reuse, uncertain create/start replay, foreign-profile refusal and
untrusted-input rejection passed. These tests use fake command execution, not a
real Docker daemon or Android image. Existing containers were preserved and the
owned test container removed. [Result](../reports/evidence/android-startup/linux-result.json)
and [log](../reports/evidence/android-startup/linux-tests.log) retain that boundary.
Actual candidate build and startup validation remain pending.
