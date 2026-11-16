# One-shot historical checkpoint recovery delivery

`node-agent checkpoint-recovery-deliver` delivers only one already-admitted
retirement or disposal operation. It reuses the original protected node config,
exclusive node state lock, installed certificate, trust pins and checkpoint
journals. Ordinary reconciliation flags in that config remain unchanged and do
not start workers, enrollment, rotation, heartbeat or qualification. No ordinary
resume, cleanup, stop, file or lifecycle action is dispatched by this command.

Keep the ordinary node service stopped. Run under its original UID with access to
the original state directory and protected configuration/credential mounts. Do not
copy the identity into an alternate writable state directory or overwrite the old
hash-addressed installed executable. Stage the reviewed recovery binary separately.
An original config using systemd credential paths or a bind-mounted state path
requires an equivalent scoped credential/mount environment; an interactive shell
cannot assume those paths exist. Preserve installer receipts and original files.

Use the operation ID and command SHA from the authenticated administrative
admission response, never the failed resume operation ID:

```sh
/path/to/reviewed/node-agent checkpoint-recovery-deliver \
  --config /path/to/original/node.json \
  --phase resume-retirement \
  --operation ADMITTED_RETIREMENT_OPERATION \
  --command-sha256 ADMITTED_COMMAND_SHA256
```

For an admitted disposal, use `--phase resume-disposal` and that disposal's own
operation/hash. Both flags bind an exact immutable command. Pending work for a
different operation, a different phase or a different hash is refused without
executing it. When no matching local journal exists, the existing authenticated
queue must return the selected operation first; this command does not skip or
process unrelated queued work. Missing or incomplete private journals fail closed.

The command has a twelve-minute overall bound. Signed preparation and mutation
expiry limits still apply. Existing receipt-first helper lookup and durable
request/preparation/execution/result handling remain in force. After a lost CP
acknowledgement, repeat the exact command: a persisted result is redelivered
without another helper call. A completed local acknowledgement can be returned
without network traffic; output records completed delivery, not fresh node health,
current authorization or guest acceptance. Unrelated journals are not compacted.
The retirement protocol may remove only its exact superseded failed-resume cache
after durable acknowledgement, as required by the existing recovery contract.

An absent, unissued or expired certificate is refused before network delivery.
The command never silently enrolls, rotates or starts certificate recovery.
Use the separate explicit certificate-recovery workflow first when required.
Certificate recovery preserves historical node state but invalidates accepted
qualification in the CP; reported generation remains unchanged. Retirement's
existing-command checks and disposal's historical reported-generation check do
not require new Ready qualification. This is not an upgrade compatibility grant:
a new helper changes observed generation, and ordinary warm resume remains gated
by its separate historical/current-generation compatibility requirements.

Validation is local source/transport evidence, not installed recovery. Focused
mTLS tests cover both phases, exact queue selection, lost-completion restart,
unchanged identity/unrelated journals, missing/expired identities, and refusal of
ordinary phases. Endpoint allowlists fail tests if heartbeat, enrollment, rotation
or other dispatch is attempted. No retained lab state is modified by these tests.
