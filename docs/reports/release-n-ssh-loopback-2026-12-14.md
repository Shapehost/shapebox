# Release N SSH staging on isolated Linux, 14 December 2026

At `acb7a019d` the [test-only fixture](../../internal/labssh/receiver_linux_test.go)
passed five runs of six cases on Linux ARM64 with OpenSSH 10.0p2, Python 3.13.5
and Go 1.27.3. The synthetic input was 33,554,449 bytes. The container's
argument limit was 2,097,152 bytes. The sender passed the input on stdin
through the [existing pump](../../scripts/lab/release_n_send.py) and the
OpenSSH client. A one-shot Go SSH server on IPv4 loopback accepted one
fixed command and started only the [receiver](../../scripts/lab/release_n_stage.py).
The receiver got its destination, size and digest locally. No shell or
uploaded program ran.

- A wrong host key, a wrong client key and an unexpected command each
  stopped the transfer before the receiver started.
- Closing the TCP connection after 4,194,304 bytes reached the receiver pipe
  caused both client and pump to fail. The receiver exited 2 with
  `incomplete input`. Its stage was empty after exit.
- A fresh attempt delivered the entire input. The test read the file back
  and checked its SHA-256, byte count, root ownership, mode `0600` and
  single link. The stage held exactly one entry.
- An existing destination caused the receiver to exit 2 with
  `destination exists`. The previous bytes remained unchanged.

Each case used new Ed25519 keys. The host key stayed in memory. The client
identity and host pin lived in private temporary storage inside the container.
The test waited for the child processes, removed the identity and pin,
checked the remaining directory entries and verified removal of its root.
No user SSH configuration, agent, credentials, lab network or ticket was used.

## Transfer through guest verification

At `cdce9a6c5`, five repetitions of the expanded nine-case suite passed
on the same isolated image. The [fixture](../../internal/labssh/testdata/launch.py)
uses the [network launcher's guest checks](../../scripts/lab/checkpoint_network_two_cycle_launcher.py)
with the report directory redirected to temporary storage. The oversized
`kernel` input is inert. Its independently fixed SHA-256 is
`be9c0b0032fcef16088973d39bcfa8d96aa842dbc052529d901934e1dac54cd3`.
The other harness files come from the trusted fixture tree. Only the
synthetic entrypoint can write the import marker. No uploaded code runs.

- After a transfer interruption or refusal to overwrite, an independent
  guest check rejected the missing or old input before import.
- After receiver publication and exit, closing TCP before sending the
  exit status left a complete matching file and a failed OpenSSH client.
  The test stopped before launch. Only the test controls this decision.
- After acknowledged delivery, a one-byte change in the bundle copy or
  replacement of the cleanup module with older contents prevented import.
- An acknowledged fresh attempt with all expected hashes reached the
  synthetic entrypoint and returned a verified two-cycle fixture summary.
  This result carries no installed cycle credit.

The fixture uses the existing sender pump and staging receiver. It does
not send an entire deployment over SSH, contact QGA or validate the remote
operator's response to a lost acknowledgment.

## Reproduce

Use the repository root, an offline Go module cache and a local ARM64 Docker
engine with the cached `golang:1.27.3` image. The run used local image ID
`sha256:e519d3b0a5b285e5aa53ab9eef02bc6bbb9cb04608389b743a136a9ce75f0d1e`.
Run the following in a fresh shell with Go 1.27.3.

```sh
set -eu
d=$(mktemp -d "$PWD/ssh-fixture.XXXXXXXX")
trap 'rm -rf "$d"' EXIT
export GOOS=linux GOARCH=arm64 CGO_ENABLED=0 GOPROXY=off
go vet -tags labssh ./internal/labssh
go test -c -tags labssh -o "$d/verify" ./internal/labssh
git archive HEAD scripts/lab | tar -xf - -C "$d"
chmod 755 "$d" "$d/verify"
docker run --rm --pull never --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m \
  --tmpfs /root:rw,noexec,nosuid,nodev,size=128m,mode=0700 \
  --mount "type=bind,src=$d,dst=/fixture,readonly" golang:1.27.3 \
  /fixture/verify -test.v -test.count=5 -test.timeout=3m
```

[TST-022](../security/findings-register.md#tst-022) remains open. This test
exercises the SSH client and receiver on one machine. It does not qualify a
remote SSH daemon, a candidate host, the external QGA uploader, ticket
delivery, or operator recovery after an ambiguous acknowledgment. The
[staging restrictions](../runbooks/release-n-staging.md) still apply.
