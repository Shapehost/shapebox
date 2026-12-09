# Limitations for tenants (beta)

This page is for project members. It lists behaviour that you can see or rely
on and that is known to be limited in the beta. The platform owner accepted
each item for the beta on 2026-12-05; they are not bugs we have missed. Each
item names its entry in the [findings register](security/findings-register.md)
for reference.

Two related pages:

- [What a fork copies and what it resets](fork-semantics.md).
- [Snapshot storage trust statement](operator/snapshot-storage-trust-statement.md):
  snapshots, publications and suspended machines are not encrypted at rest,
  and the platform operator can read them.

To report a security problem, including one of these limits being worse than
described here, see [SECURITY.md](../SECURITY.md).

## Data you send to a machine

**Deleted command and file payloads are not securely erased** ([BRW-30](security/findings-register.md#brw-30)).
The private input and output of `exec` commands and file transfers can be read
back for 15 minutes after the command expires. After that the control plane
stops returning them and a background job deletes them from its database in
small batches. That is a deletion, not an erasure:
the bytes can stay in the database's storage, its write-ahead log and its
backups until those are overwritten or expire. A node or guest that was
offline also keeps its copy until it comes back and cleans up. Do not send
secrets through `exec` or file transfers that must not outlive the command.

**Forks copy your data and credentials** ([SNP-34](security/findings-register.md#snp-34)).
A machine restored from a snapshot or a publication gets a byte copy of the
source's disks, including application data, SSH keys, tokens and passwords.
Nothing is scrubbed; only the operating-system identity is reset. Every
restore answer and the dashboard say so. Details:
[what a fork copies](fork-semantics.md).

## File transfers

**Browser downloads are held in memory** ([BRW-32](security/findings-register.md#brw-32)).
The dashboard downloads a whole file into browser memory, checks it, and only
then offers to save it. Files are limited to 64 MiB, so this is at most 64 MiB
per download, but a low-memory device may struggle.

**A download copies the file once, not atomically, and does not resume** ([BRW-35](security/findings-register.md#brw-35)).
When you start a download, the file is copied out of the machine. If a program
in the machine changes the file during that copy, the copy can mix old and new
contents. Retrying the same download sends the same copy again, from the
start; there is no resume from the byte where it stopped. To get the current
contents, start a new download. To get a consistent copy of a file that
changes, stop the program that writes it first.

**A failed command-line download leaves a partial file** ([BRW-36](security/findings-register.md#brw-36)).
`shapebox` writes a download to a new file and never overwrites an existing one.
If writing fails part way, the partial file stays where it is and `shapebox`
reports the failure. Check or delete that file, and retry to a new
destination. Cancelling may not interrupt a disk read or sync that is already
blocked in the kernel, so a cancel can take a while to finish.

**An upload never replaces an existing name** ([BRW-83](security/findings-register.md#brw-83)).
If a file, folder or link with the upload's name already exists in the
workspace, the upload is refused at its last step with `conflict` and reason
`target_exists`, and the dashboard says so. Nothing in the workspace changes,
the transfer is released, and you can upload again under another name.

**A failed save into the machine can stay held** ([BRW-37](security/findings-register.md#brw-37)).
An upload is saved into the machine by renaming it into place as its last
step. If that rename fails for another reason (for example a disk error), or
the machine stops at that moment, after the platform has recorded that the
rename is about to happen, the transfer stays held as uncertain. It is not
retried automatically. While it is held, every later upload and download on
that machine is refused: the upload is still staged, so the held transfer
keeps the machine's whole transfer allowance. (An uncertain upload whose bytes
have already left staging holds only its own transfer.) The operator's journal
repair command does not clear this case either; ask the platform operator, who
may have to recreate the machine to clear it.

## Terminals and shells

**A control-plane restart can lose replies in flight** ([BRW-33](security/findings-register.md#brw-33)).
If the control plane restarts while a terminal input or command is on its way,
you may see its result as unknown. The dashboard and `shapebox` do not resend it
for you, because it may already have run. Reconnecting gets the same shell
back only while the machine's guest agent has not restarted.

**Shells do not survive a guest agent restart or a cold restart** ([BRW-39](security/findings-register.md#brw-39)).
A terminal session lives in the guest agent. If the agent restarts, or the
machine is stopped and started again, the session and anything running only in
it are gone. Your files are not affected. Run work that must outlive the session as
a service in the machine (for example a systemd unit), not as a process started
from the terminal.

## Root inside your machine

**Root in your machine can tamper with the guest agent's own records** ([BRW-38](security/findings-register.md#brw-38)).
You have root in your machine, so you can change the files the guest agent
uses to track file transfers. That can only break transfers to and from your
own machine. The platform does not trust those records for anything outside
it, and no other tenant is affected.
