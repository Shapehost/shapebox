# S35 local HTTP mutation checks during PostgreSQL outages

On 2026-12-14, `TestDatabaseOutageHTTPMutations` exercised the create and stop
routes over loopback HTTP with PostgreSQL 16.16 and Go 1.27.3 on macOS arm64.
The fixture supplied a valid session, origin and CSRF token, a template with
available capacity and an existing machine with a synthetic running report.

The proxy first refused connections and then accepted them without replying.
One case cut the shared authentication and machine pool. The other kept
authentication connected so both requests reached machine admission.

| Per test run across both cases | Create | Stop |
| --- | --- | --- |
| During the two faults | 4 × 503 | 4 × 503 |
| First retry after recovery | 2 × 202 | 2 × 202 |
| Same-key replay | 2 × 202 | 2 × 202 |

Every 503 returned only `{"error":"temporarily_unavailable"}`. After each
failure a direct connection found unchanged counts of operations, machines,
active reservations, stop requests and outbox events. The original machine's
desired and observed states also stayed unchanged.

After forwarding resumed, the same handler accepted both original requests.
Only the second successful submission reported replay. Machine and operation
IDs matched across submissions. Each case persisted one create operation with
one new machine and active reservation, plus one stop operation and request
for the existing machine. Its desired state changed to stopped while its
observed state remained running pending node confirmation.

To repeat with `SHAPEBOX_TEST_DATABASE_URL` pointing to disposable PostgreSQL
over TCP, run the following command from the repository root.

```sh
go test -tags=integration -race -v -shuffle=on -count=3 \
  -run '^Test(DatabaseOutageHTTPMutations|ReadyzTracksDatabaseOutageAndRecovery|MachineHTTPProjectRolesAndCSRF)$' ./internal/httpapi
```

The [installed outage drill](../runbooks/resilience-drills.md#m7-database-outage--postgresql-outage)
remains open. These short connection faults leave PostgreSQL running. The
test does not measure a two-minute outage, live guest continuity, node
backoff, journal recovery or replay of pending node reports and acknowledgments.
