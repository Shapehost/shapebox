# Independent client compatibility review, 13 December 2026

**[X13](../plans/completion/integrations.md#x13) remains open.** The current
v1 handler passed the local checks below. Withhold support for every proposed
server integration. No registered-client listener, delegated issuance or
enabled grant path was available. No standalone installation, production TLS,
release upgrade, restore or rollback was exercised.

## Versions and scope

| Component | Evidence |
|---|---|
| Server | Source through `08ea35f4279ae0d7d3046b548f5a849b84039041`, including X07–X10. Development loopback HTTP handler, private PostgreSQL 16.16, Go 1.27.3 on darwin/arm64. |
| Independent client | Python 3.9.6 standard library, probe below. One synthetic browser session per fixture. No shared decoder or Go client library. |
| Existing clients | Same-tree Go user client and CLI recovery tests. Browser HTTP fixtures only. No released binary, browser UI, previous server or previous client in this run. |
| Feature states | Delegation absent throughout. Terminal broker absent and present in separate synthetic fixtures. Desktop, file stream and preview flags false in both. This tests flag reporting and selected reads only. |

## Support matrix for this source revision

The evidence column identifies passing local checks. Each row links to the
design under review. All claims in the last column remain withheld.

| Proposal | Existing behavior checked | Missing evidence or decision |
|---|---|---|
| [X01 Trust](server-client-trust.md) | `TestServerClientHeaderCannot*` and Python. A bearer header alone cannot replace a session or authorize an attachment. | Separate listener and key custody, two registered clients, rotation on reused connections, end-to-end redaction. |
| [X02 Sessions](delegated-sessions.md) | Browser bootstrap, logout protections, session loss on streams and user client redirect handling. | Exchange, audience and scope, fresh authentication, remote sign-out, atomic audit and revocation. |
| [X03 API](api-compatibility.md) | `TestAPICompatibility*` and Python. Current v1 field case, query refusal, selected errors and inventory paging. | Cross-version readers and servers. A legacy struct decoder cannot qualify an older binary. Pages have no shared snapshot. |
| [X04 Replay](server-client-replay.md) | Shared project admission keys, request budgets across routes and trusted forwarding address selection. | Client-specific replay scope and budgets, single disclosure after response loss, independent replica and failover tests. |
| [X05 Accounts](portable-accounts.md) | Local role removal, sole-owner protection and disablement across sessions. | Provider and notification outage, invitation redemption, recovery and challenge invalidation on restore. |
| [X06 Inventory](machine-inventory-policy.md) | Delete refusal and retry, lease expiry requesting suspension. | Delegated visibility and actual resource release. A request to suspend cannot establish reclamation. |
| [X07 Feeds](resumable-change-feeds.md) | Operation SSE reconnect, gaps, session isolation, foreign history and revocation. | Project and pool feeds, durable restore epochs, cross-replica backpressure and per-client revocation. |
| [X08 Interactive](interactive-client-transport.md) | Ticket isolation and released-controller refusal in store fixtures. | Delegated relay, real guest input and disconnect, TLS preview isolation and slot recovery. |
| [X09 Files](scoped-file-access.md) | Two-project download isolation, expiry and release using synthetic guest responses. | Scoped listing, handle races, live withdrawal and verified spool removal. Linux filesystem tests were outside this run. |
| [X10 Pools](pool-operator-apis.md) | Platform authority and ticket binding, stale heartbeat and drain during admission. | Pool labels grant no operator authority. Prove last-operator recovery, pool moves, sustained drain and audited removal. |
| [X11 Snapshots](snapshot-portability.md) | Visibility after role change, failed restore collection fencing and live capture refusal. | Independent source-absent restore, guest hashes, real cleanup receipts and capacity reconciliation. Live capture needs separate qualification. |
| [X12 Usage and jobs](usage-execution-evidence.md) | Reservation units, replay and retained job evidence visibility. | Metered intervals, restart deduplication, installed job execution, unsupported image refusal and physical cleanup after lost contact. |

## Compatibility decisions before enabling anything

1. **Keep the delegated response separate.** The Python probe found
   `DesiredState` and `ObservedState` in the authorized operation response.
   X02 permits only operation ID, status and revision. Forwarding the browser
   response or using it for X07 gap recovery would exceed that scope.
   [X04's same-project output finding](server-client-replay.md) also requires
   an explicit sharing decision for both direct lookup and replay before
   exposing execution results.
2. **Preserve browser behavior.** The existing handler accepts a valid
   cookie with an unrelated Authorization header. X02 requires refusing
   mixed credentials on its separate listener. Test both outcomes and keep
   client keys out of browser sessions. Pin X02's stricter original sign-in
   deadline in exchange tests, including a delayed approval and lock wait.
3. **Prove audit and rollback together.** Require durable client, person,
   session and decision attribution without secrets. Interrupt audit commit
   and lose the reply. Verify no premature disclosure or repeat issuance.
   Test old and new schemas, disabled startup, rollback and backup restore.
   Revoke stale grants, handles and cursors before permitting access again.
4. **Repeat at freeze.** Record exact candidate and predecessor digests.
   Install, upgrade and recover standalone with every integration absent and
   no external dependency. Repeat affected CLI and real browser journeys with
   each approved extension enabled and disabled, then test two independent
   clients, people and projects against the deployed listener. No installed
   gate follows from these local results.

## Reproduction notes

The following selection passed 31 top-level tests with the race detector
and a private test database. Five additional CLI recovery tests passed on
a disposable SCRAM-protected loopback PostgreSQL instance named
`shapebox_test`. The first recovery run stopped at the database guard
because the shared fixture uses a Unix socket and database `test`.
Keep the guard in place and use the required separate fixture.

```sh
go test -p 1 -race -count=1 -tags integration -v \
  -run '^Test(ServerClient|APICompatibility|ForwardingTrustedProxyUsesRightmostUntrustedHop|SharedBudgetAcross|AdmissionReplaySharedBy|PortableAccounts|InventoryPolicy|ChangeFeed|InteractiveTransport|ScopedDownload|PoolOperator|SnapshotPortability|ExecutionEvidence|UsageEvidence|BrowserBootstrapSessionAndScope|OperationSSEAuthorizationRevocation|LocalRecovery|AuthorizationFailurePreserves|RedirectNeverForwards|SessionRedactionExpiry|WatchStreamAuthorizationLoss)' \
  ./internal/httpapi ./internal/machines ./internal/userclient

# With SHAPEBOX_TEST_DATABASE_URL pointing to the separate recovery fixture
go test -p 1 -race -count=1 -tags integration -v -run '^TestLocalRecovery' ./cmd/shapebox
```

The Python probe ran from a temporary Go test overlay in
`internal/httpapi`. Start a fresh [terminalRunningFixture](../../internal/httpapi/terminal_relay_integration_test.go)
for each case. In the off case clear the handler's `terminalBroker`,
`terminalContext` and `terminalSlots` before the first request. The initial
attempt using only [newEventFixture](../../internal/httpapi/operation_events_integration_test.go)
returned 404 on inventory because it lacks the [machine store](../../internal/httpapi/machines.go).
Both final cases keep that store and one machine. Supply a JSON array
through stdin to `python3 -I` running this script, with the fixture URL,
synthetic cookie pair, project ID, operation ID and broker boolean.
Never pass credentials on the command line.

```python
import http.client,json,sys,urllib.parse,ipaddress
address,cookie,project,op,on=json.load(sys.stdin)
url=urllib.parse.urlsplit(address)
assert ipaddress.ip_address(url.hostname).is_loopback
def get(path,status=200,h=None):
    c=http.client.HTTPConnection(url.hostname,url.port,timeout=4)
    c.request("GET",path,headers=h if h is not None else {"Cookie":cookie})
    r=c.getresponse()
    assert r.status==status,(r.status,status)
    assert r.getheader("Cache-Control")=="no-store"
    d=json.load(r)
    c.close()
    return d
s=get("/v1/session")
assert s["terminal_relay_enabled"] is on
assert not any(s[f+"_enabled"] for f in ["desktop_relay","file_stream","preview"])
assert get("/v1/session",401,{"Authorization":"Bearer "+cookie.split("=",1)[1]})["error"]=="unauthorized"
base="/v1/projects/"+project
assert get("/v1/version",404)["error"]=="not_found"
assert get(base+"/machines?limit=1&limit=2",400)["error"]=="query_not_supported"
assert len(get(base+"/machines")["machines"])==1
o=get(base+"/operations/"+op)
assert o["ID"]==op and o["ProjectID"]==project and "Revision" in o and "Status" in o
assert "DesiredState" in o and "ObservedState" in o
assert get("/v1/projects/foreign/operations/"+op,404)["error"]=="not_found"
```

## Terminal and preview combinations on 16 December

The [committed fixture](../../internal/httpapi/independent_client_integration_test.go)
at `4b42ff868` starts the v1 loopback handler and passes a synthetic
browser session to a [Python client](../../internal/httpapi/testdata/independent_client.py)
on standard input. Each session owns two projects. A pending preview
exists in one project. The other project cannot read it even though the
same user owns both. With previews disabled the route stays hidden in
both projects. The client also checks the session flags, machine and
operation responses, cache policy and refusal of a bearer header alone.

On 17 December the expanded client at `189c99f98` verified the exact
machine and project IDs and the empty inventory of the second owned
project. Reading the first project's operation through the second
project returned 404. All four combinations passed with race detection
and PostgreSQL 16.16.

All four terminal and preview combinations passed three runs with the
race detector, Python 3.12.13 and disposable PostgreSQL 16.16. The
existing three-package compatibility selection above also passed all
34 top-level tests in this working tree. This run did not repeat the
separate recovery CLI drill.

To repeat the four combinations, point `SHAPEBOX_TEST_DATABASE_URL` at
a disposable test database with schema creation privileges and run

```sh
go test -tags integration -race -v -count=3 -run '^TestIndependentClientPreviewMatrix$' ./internal/httpapi
```

The fixture injects brokers directly and performs HTTP reads. X13 still
needs the enabled delegated listener, production TLS, upgrade and
rollback evidence, and installed client compatibility checks.

## Inventory, replay and sign-out on 23 December 2026

At `1717c1a1a`, Python 3.12.13 exercised the v1 loopback handler under
Go 1.27.3 on darwin/arm64 with PostgreSQL 16.16. Both
`TestAPICompatibilityInventory` and `TestIndependentClientPreviewMatrix`
passed with the race detector. Each of the four terminal and preview
combinations used a fresh synthetic browser session.

| Surface | Observed by the independent client | Still unverified |
|---|---|---|
| X03 inventory | One active machine and three history pages in order. The client followed each returned cursor and required its omission on the final page. | Consistency across concurrent writes and compatibility with older releases |
| X07 operation events | Three revisions, replay after each cursor, empty replay at the end and explicit errors for malformed, foreign-project and ahead cursors | Project and pool feeds, restore epochs and failover |
| X02 browser sign-out | The client received the pending operation's first event, signed out over a second connection, received HTTP 204 and observed EOF on the original connection. The Go fixture observed one stream at logout and zero afterward. | Registered client sign-out, delegated sessions and replica propagation |

The pending operation stayed open throughout sign-out. This separates
stream closure from normal operation completion. The fixture still uses
injected brokers. Standalone installation, upgrade and recovery without
integrations and a repeat at candidate freeze remain required for X13.

## Operation replay across process exits

The [restart fixture](../../internal/httpapi/independent_client_integration_test.go)
uses a separate API process and Python client for each request sequence.
The first client disconnects after the requested event, saves its
revision-zero cursor and checks a pending snapshot. Only after both
processes exit does the fixture commit the running and succeeded
transitions. The replacement client must receive exactly revisions
one and two, reach EOF and read the matching succeeded snapshot.

The original session signs out over HTTP with a CSRF token and
matching origin. A second session for the same account must still
replay the cursor. Removing the middle lifecycle row in the disposable
schema must then return HTTP 409 with no partial stream. The second
session must still read the terminal snapshot. The revoked session
must receive HTTP 401 for session, stream and snapshot requests both
before and after the gap.

At `794e45df6` the [PostgreSQL HTTP job](https://github.com/Shapehost/shapebox/actions/runs/52020106180/job/160842339360)
passed all four terminal and preview combinations and ran the initial
process restart case successfully in 2.89 seconds. That earlier case
started with a completed operation and revoked a session directly.
At `ac656634c` the [HTTP integration job](https://github.com/Shapehost/shapebox/actions/runs/52021632668/job/160847152721)
passed all four combinations and the extended restart test in 3.21 seconds
for the restart case. This includes disconnected progress, two-session
logout and the gap check.

This covers a process boundary on loopback. The database stays available
throughout. Database failover, restore epochs, installed upgrades and
delegated access remain open.

## Project creation after response loss

The [independent client](../../internal/httpapi/testdata/independent_client.py)
runs two cases. One discards the first successful creation body after
receiving HTTP headers. In the other, the API test server buffers the
handler response and closes the connection before sending any headers.
The client must observe a disconnect. After shutdown the server must
confirm exactly one deliberate interruption of a successful response.
Both processes exit. The fixture checks the committed receipt in PostgreSQL
before two concurrent retries use the original key on a replacement API.
Both must return the same receipt. A changed project name must return
HTTP 409. The database must still contain one new project, one owner
membership, one successful creation operation and one audit event bound
to the original session.

## Inventory continuation across a commit

The viewer discovers the project through the API. The first Python
process saves the actual history cursor while an uncommitted transaction
holds inserts on both sides of that cursor. After commit, continuation
must include the later ID and omit the earlier one. A new walk must
include both. The client also compares active and unpaged inventory.
Removing the viewer membership must leave its session live, return an
empty project list and refuse the saved cursor with HTTP 403. The owner
must still be able to continue. Only clients restart during this check.
Hosted execution and comparisons with older releases remain pending.
