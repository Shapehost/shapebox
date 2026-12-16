# Release N offline staging

[The local receiver](../../scripts/lab/release_n_stage.py) takes one approved,
non-secret file on stdin. The [transport audit](../reports/lab-transport-2026-12-13.md)
found that the old writer could leave a truncated archive under its final name.
This receiver publishes only after checking the whole stream and reading the
staged bytes back. It never runs uploaded code.

This is a local test procedure. It leaves the external uploader, pinned payloads
and installed workflows unchanged. Keep L08D ahead of L01. Do not send tickets,
ticket hashes, private keys or credentials through this interface. The old
precreated ticket cannot be overwritten here. Enrollment needs a separate
reviewed handoff.

## Stage a fixture

Use a trusted checkout and Python 3.12. Prepare a fresh, private `0700` directory
without concurrent writers. Specify its physical absolute path in `STAGE`.
Each path component must be a directory without symlinks. Ancestors must belong
to root or the effective user and deny group and other writes, except for
root-owned sticky directories such as Linux `/tmp`. The stage itself must belong
to root by default. The explicit `--fixture` flag permits a stage owned by the
current user for offline testing.

Take the basename, byte count and lowercase SHA-256 from independently
reviewed evidence. For an archive use the approved [format 4 build](release-n-format4.md)
and verified manifest. For an installer fixture retain the approval digest
outside the stage and use the approved artifact pins. Bind sizes and the
synthetic observation document separately. A digest supplied by the sender
alone cannot establish provenance.

For example, set `SOURCE` to a local synthetic kernel input and `SIZE` and
`PIN` to its expected values. Run from the checkout root.

```sh
set -eu
umask 077
python3 -I -B scripts/lab/release_n_stage.py --fixture \
  --directory "$STAGE" --name kernel --bytes "$SIZE" --sha256 "$PIN" < "$SOURCE"
```

The allowlist covers format 4 lab distribution filenames, the public key,
bootstrap verifier, guest bootstrap, Shapebox and node agent binaries, and
[offline installer](../../scripts/lab/release_n_lab02_install_v4.py) fixture
names. Send one file per invocation. Close stdin at the declared length.
For the [Android qualification fixture](release-n-format4.md#managed-android-service-inputs),
stage `SHA256SUMS` and `android-profile.json` under those exact names.
The sender and receiver limit each metadata file to 1–4096 bytes.
Use the digest of the original profile file including its final newline.
The general limit for other files is 1 byte through 8 GiB. The receiver
reads at most 64 KiB at a time and checks one extra byte for EOF.
The CLI sets a 30-minute alarm.

Only consume a complete set after every invocation exits zero. Run independent
release and installer checks on the full set. An individual transfer cannot
approve a release, authenticate observations or authorize installation.

## Failure handling

- A missing byte, extra byte, failed write, unexpected owner, changed directory
  or wrong digest stops publication. Existing destinations, including dangling
  symlinks, are never replaced. Never run a previous harness on failure.
- Linux requires a filesystem with `O_TMPFILE` and access to `/proc/self/fd`.
  Unpublished bytes disappear on descriptor close, including after process death.
  macOS uses an exclusive random `.incoming-` name and removes it after
  checking its identity. An uncatchable interruption can leave that private
  name behind. A substituted entry is deliberately left alone.
- Both platforms create `0600` files and use a no-replace hard link. Wait
  for success before reading. On macOS two names briefly reference the inode.
  A failure after linking, including a directory sync error, may leave a
  complete destination without a successful exit. Stop, preserve the failed
  stage for inspection and retry in a fresh directory. Never infer success
  from the presence of a file.

## Verify locally

```sh
python3 -I -B scripts/lab/test_release_n_stage.py -v
```

The [tests](../../scripts/lab/test_release_n_stage.py) include a real stdin
pipe, interruption and replay through the synthetic installer fixture. They
do not qualify SSH or QGA delivery, remote host identity, ticket handling,
purge process checks, live preflight or installed cleanup.

## Send through a local pipe

The [fixture sender](../../scripts/lab/release_n_send.py) starts only the
checkout's receiver with the current Python interpreter, isolated imports,
an empty child environment and no shell. It has no host or command argument.
Use local storage. Create a second physical `0700` directory `INPUTS` under
the same ownership rules as `STAGE`. Put only approved non-secret inputs
there under their exact destination names. Each must be a regular file owned
by the effective user with one link and no group or other write access. Keep
both directories exclusive throughout the transfer. A permitted filename
cannot prove that its contents are safe to send.

```sh
python3 -I -B scripts/lab/release_n_send.py \
  --source-directory "$INPUTS" --directory "$STAGE" \
  --name kernel --bytes "$SIZE" --sha256 "$PIN" --timeout 120
```

The sender selects fixture mode for a non-root effective user. It streams
at most 64 KiB per block over a nonblocking pipe, withholding the final
block until it verifies the length, digest and identities of both the source
file and its directory. Earlier bytes
can reach the private receiver before sender verification. The receiver
independently checks the stream. The sender waits for zero exit and rechecks
the stage directory identity. The pipe and exit wait share a deadline of
1–1800 seconds, default 1800. This cannot interrupt a blocked filesystem
operation. On failure the sender closes the pipe and allows two seconds for
cleanup before killing and reaping a stalled receiver. Follow the failure
procedure above even if the timeout happens after publication. There is no
automatic retry, execution or purge.

The [interruption results](../reports/s06-staging-sync-2026-12-14.md#abrupt-receiver-death-during-publication)
show which names can remain after abrupt receiver death on Linux and
macOS. A visible file alone cannot confirm completion.

## Protected enrollment handoff proposal

This requires review and a separate implementation before installed use.
The [older procedure](../reports/lab-transport-2026-12-13.md) precreates
`node.ticket`. The [format 4 review](../../scripts/lab/release_n_lab02_install_v4.py)
expects `/etc/shapebox-input/ticket`. Neither path is an upload target here.

1. Complete independent release verification and bind the installation,
   authenticated host, reserved node ID and runtime trust to one approved
   enrollment attempt. Issue a short-lived single-use ticket just in time.
   Use a separate authenticated, encrypted channel to a fixed privileged
   helper. Pass the ticket only on a private descriptor. Exclude ticket
   bytes and hashes from arguments, environment, traces, reports and logs.
2. Require exclusive access to a verified root-owned `0700` input directory.
   Refuse existing entries. Use a bounded frame and deadline, a root-owned
   `0600` unnamed file, exact length and authenticated completion. Check
   identity and link count before and after no-replace publication. Reject
   substitution without removing an unknown file. Disable the old precreation
   step for this workflow.
3. Have the reviewed installer deliver the ticket as the node unit's
   `/run/credentials/shapebox-node.service/ticket` credential. Require an
   authenticated enrollment receipt for the expected node and confirmed
   single-use consumption. Remove the verified source inode and confirm
   the service can restart without the ticket before retiring its credential.
   Keep the ticket out of recovery archives.
4. On interruption or ambiguous consumption, stop, reconcile with the
   issuer and revoke any unused ticket. Check source and credential removal
   before issuing another. Retain only non-secret attempt IDs and outcomes.
   Exercise expiry, replay, host mismatch, cleanup and restart in a separate
   qualification window. [L08D passed](../reports/release-n-lw8-disk-2026-12-13.md#terminal-verification). L01 remains held.

## Local sender results

Run `python3 -I -B scripts/lab/test_release_n_send.py -v`. Eight
[sender tests](../../scripts/lab/test_release_n_send.py) passed on macOS
with Python 3.12 and as root on isolated Linux ARM64 with Python 3.13
using the receiver from `513ad500d`. They cover a transfer
over 32 MiB, effective ownership, mode and link count, short pipe writes,
invalid claims and paths, replacement of the source file or its directory,
digest refusal, preservation of an existing destination, interruption with
cleanup and a fresh retry, and timeout with a stopped receiver. Forced termination checks child reaping
and absence of a final file. It cannot guarantee removal of a private macOS
temporary name. These checks used local fixtures and no credentials.

## Authenticated loopback fixture

Run the [transport tests](../../scripts/lab/test_release_n_remote.py) with
Python 3.12 and the OpenSSL command-line tool in a trusted environment.

```sh
python3 -I -B scripts/lab/test_release_n_remote.py -v
```

The [fixture](../../scripts/lab/release_n_remote.py) uses a separate receiver
process and a one-shot TCP listener on `127.0.0.1` with an ephemeral port.
There is no remote host argument or shell. Tests generate disposable key
pairs inside a private temporary directory and provision the exact peer
certificates locally before connecting. TLS 1.3 authenticates both peers.
The client also checks the server certificate's IP address. A different
certificate for the same address fails. Only disposable keys belong here.

The receiver fixes its directory, basename, size and digest locally.
It sends the approved claim first. The client checks agreement before
streaming, then checks the source digest and file and directory identities
before sending a completion marker. The receiver accepts one frame of
exactly the declared length followed by that marker. It ignores any further
traffic and acknowledges only after the staging function returns. A socket
deadline covers connection, handshake and frames on each side. Local disk
operations can exceed it. Keep the same exclusive directory and trusted
source assumptions as for the local sender.

Eight tests passed on macOS with Python 3.12 and as root on isolated Linux ARM64 with Python 3.13. With a receiver umask of
`000`, a transfer over 32 MiB produced a single-link `0600` file owned
by the effective user. Tests cover peer and address mismatch, unsafe
modes, rejected names, claim disagreement, corruption, interruption before
completion, timeout, refusal to replace an existing file and fresh retry.
The test harness waits for receiver exit and checks for leftover files.
If acknowledgment is lost, the sender fails even when a complete file
remains. Preserve that stage for inspection and use a fresh one for retry.

These checks establish behavior between two processes on one machine.
They leave root ownership on a candidate host, production trust provisioning,
SSH and QGA delivery, protected enrollment, process inventory and purge
unverified. LAB-18 and TST-022 remain open.

## Completion after directory sync

The [receiver completion checks](../reports/s06-staging-sync-2026-12-14.md)
keep the verified file open through the final directory sync. A changed
directory, destination inode, owner, mode, size, link count or file timestamp
can now prevent acknowledgment even after the final name appears. Preserve
that stage on failure and use a fresh directory for retry. Keep both
directories exclusive and independently verify the approved inputs before
use.
