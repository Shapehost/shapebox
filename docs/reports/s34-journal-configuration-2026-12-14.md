# Offline journal configuration check, 14 December 2026

The [operator procedure](../runbooks/journal-configuration.md) separates
host diagnostic retention from application audit retention and the
owner's [alert-channel decision](../decisions-brief.md). The exercise
chose no retention period or shipping destination.

Four [configuration tests](../../tools/journal-config-summary/main_test.go)
and seven [incident tests](../../tools/checkpoint-journal-summary/main_test.go)
passed under the race detector on macOS ARM64 with Go 1.27.3. Go vet
passed for the configuration reader.

```sh
go test -p 1 -race -v -count=1 ./tools/journal-config-summary ./tools/checkpoint-journal-summary
go vet -p 1 ./tools/journal-config-summary
```

The synthetic drop-in changed storage, disk limit and syslog forwarding.
The reader counted all three reassignments and retained the final values.
The expected JSON excluded private comments, an unknown directive value,
a socket path, an upload URL and a key path. An upload section containing
only a commented URL produced empty settings. Malformed, truncated and
oversized inputs produced a fixed refusal with no summary. Reader and
writer errors omitted the supplied error text.

No live journal, configuration or installed service was inspected or
changed. No messages were sent. [OPS-13](../security/findings-register.md#ops-13)
remains open for host policy, installed configuration, actual recovery
of retained logs and confirmation of any approved forwarding route.

## Service routing

At `226d4dc4e`, the [Unit reader](../../tools/journal-config-summary/unit.go)
added offline checks for the four installed service names. The seven
reported properties distinguish the output and error routes, journal
namespace category and per-unit rate limits. An inherited descriptor
remains unresolved. A named journal's identity stays private.

All 15 top-level race tests across the two tools passed. Both vet
configurations passed for the reader. Independent review confirmed
the installed unit names and refusal of unsupported exports. These
fixtures cannot demonstrate persistence after rotation, forwarding,
or actual retention on an installed system.

## Scheduled backup service on 25 December 2026

All nine tests in `tools/journal-config-summary` passed locally under
the race detector. The [backup service test](../../tools/journal-config-summary/unit_test.go)
checked the exact seven properties for a synthetic export of
`shapebox-control-plane-backup.service`. The summary reported a named
journal without disclosing its namespace. The timer, an instance name,
a similarly named service and a path each produced the same refusal
with empty standard output.

The [backup schedule](../runbooks/control-plane-backup-schedule.md)
uses the service journal for diagnostics. Installed log retention through
rotation and delivery through an approved forwarding route remain unverified.
