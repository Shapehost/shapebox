# Inventory host journal settings offline

Use the [configuration reader](../../tools/journal-config-summary/main.go)
to review a known host's existing systemd journal settings. It accepts
ordered plain text on standard input. It never queries the host, loads
referenced files, sends messages, installs settings or selects a policy.
Use it separately for each host. Container logs, guest console tails,
application state journals and audit records have different lifetimes.

## Inputs

Use complete authorized copies of the output of the following read-only
commands, captured separately on the relevant host. Record the machine,
systemd version, namespace, capture time and command exit status privately.
Use the default journal namespace with this procedure.

```sh
systemd-analyze cat-config systemd/journald.conf
systemd-analyze cat-config systemd/journal-upload.conf
```

Check each command's success before using its output. The second applies
only when systemd journal upload is in use. Preserve base files and
drop-ins in the order shown. Keep the originals access-controlled.
Configuration can name destinations, certificate files and other private
details. Never paste the raw exports into an issue.

Build the reader in a local checkout, then use one export at a time.

```sh
go build -o journal-config-summary ./tools/journal-config-summary
./journal-config-summary Journal < "$JOURNAL_EXPORT"
./journal-config-summary Upload < "$UPLOAD_EXPORT"
```

Exit 0 means the reader summarized the supplied text. Exit 2 means usage,
input or output failed. Discard any output on failure. Review the
originals separately if a setting uses unsupported syntax.

## Service output routing

For each installed Shapebox service, use a separate authorized export of
these seven properties. Substitute `shapebox-control-plane.service`,
`shapebox-helper.service` or `shapebox-network.service` for the node
unit as appropriate. If the [backup schedule](control-plane-backup-schedule.md)
is installed, also collect a separate export for
`shapebox-control-plane-backup.service`. The timer only triggers the job.
Review the service for its output and error routes. Keep each original
in restricted storage and check the command's exit status. The `--all`
flag preserves empty values.

```sh
LC_ALL=C systemctl show --no-pager --all \
  --property=Id,LoadState,StandardOutput,StandardError,LogNamespace,LogRateLimitIntervalUSec,LogRateLimitBurst \
  shapebox-node.service
```

Read that copy offline with the same tool.

```sh
./journal-config-summary Unit < "$UNIT_EXPORT"
```

The `reported_properties` object reflects the service manager's view,
which may include defaults. The service must be loaded. Missing,
duplicate and extra properties, unrelated services, paths in stream
values and unsupported spellings cause refusal. Supply exactly seven
LF-terminated lines with one property per line, in any order. If a
systemd version omits a property, review the export privately. Never
fill in missing values.

- `StandardOutput` and `StandardError` are destination categories.
  `inherit` remains literal. Check the inherited descriptor separately.
  A journal destination alone cannot establish that the process wrote
  a message or the journal stored it.
- `LogNamespace` becomes `default` for an empty value or `named` for a
  nonempty supported name. The reader accepts up to 63 ASCII letters,
  digits, underscores, hyphens and interior or trailing dots. A named
  journal requires its own configuration review. Keep its name private.
- `LogRateLimitIntervalUSec` preserves the displayed quantity. The reader
  accepts the duration subset below, single `ms`, `us` or `µs` quantities
  and `infinity`. `LogRateLimitBurst` must be a canonical unsigned
  32-bit decimal. Check host defaults and suppression messages before
  interpreting zero values or estimating retained history.

## Journal and upload interpretation

The reader records the last explicit assignment of each listed key.
`reassignments` counts repeated tracked keys. `other_assignments` counts
unreported directives, including spelling variants and vendor extensions.
Review those directives privately. An omitted setting is unknown. The
reader does not infer a compiled default, validate systemd version support,
verify file boundaries or establish which configuration was loaded.

| Section and keys | Meaning of the output |
| --- | --- |
| Journal · `Storage` | Explicit `auto`, `persistent`, `volatile` or `none`. For `auto` check the host's actual journal location. |
| Journal · `SystemMaxUse`, `SystemKeepFree`, `SystemMaxFileSize`, `SystemMaxFiles` | Persistent journal limits. The corresponding `Runtime` keys cover volatile storage. |
| Journal · `MaxRetentionSec`, `MaxFileSec` | Age and rotation settings. Space pressure can remove records sooner. Zero retention age disables age-based deletion. |
| Journal · `RateLimitIntervalSec`, `RateLimitBurst` | Journal rate controls. Check per-unit overrides and suppression messages separately. |
| Journal · `ForwardToSyslog`, `ForwardToSocket` | Boolean syslog forwarding or presence of a socket assignment. Forwarding to a local service cannot establish off-host delivery. |
| Upload · `URL` | Only `present` for a nonempty assignment. The reader never outputs or validates the endpoint. |

The supported subset uses UTF-8, LF-terminated lines up to 16 KiB
excluding LF and a 1 MiB export limit. Use one section type, complete
single-line assignments, ordinary directive names and whole-line
comments. Tracked settings with an empty value require manual review.
Sizes use decimal integers with optional uppercase K, M, G, T, P or E.
Durations use nonnegative whole seconds or one suffix from `s`, `min`,
`h`, `d`, `day`, `days`, `w`, `week` or `weeks`. The output preserves
quantity spellings. Check numeric ranges against the host's systemd
documentation.

## Evidence still required

Compare explicit settings with the separately approved diagnostic
retention requirements. No period or forwarding destination is assumed.
Confirm actual journal storage, readable history and remaining disk space.
For a planned rotation or host interruption, preserve original records
and compare the same incident interval across the resulting segments.
The [checkpoint summary](../reports/s34-checkpoint-journal-summary-2026-12-14.md)
can check selected helper and node records.

Review service arguments, other shippers, command-line overrides and the
receiver's independent acceptance record. A configured URL cannot show
that a service ran or that a message arrived. A missing upload export
says nothing about other shipping agents. Only a separately authorized
installed exercise can establish delivery or survival across interruption.
