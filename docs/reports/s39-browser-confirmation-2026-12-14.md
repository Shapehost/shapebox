# Dashboard cleanup and IPv6 loopback confirmation

The [runner](../../scripts/ci/dashboard_browser.py) accepted an IPv6
loopback database URL at `44e93a791`. The
[OIDC fixture](../../internal/httpapi/oidc_browser_integration_test.go)
refused it before creating its schema. On a private PostgreSQL 16.16
cluster listening only on `::1`, the test stopped with
`isolated loopback database required`.

The fixture now accepts either literal loopback address for the primary
connection and each fallback. It still requires `shapebox_test`.
The address decision covers six cases including a hostname, another
database and a non-loopback fallback. Both the OIDC and account recovery
database checks passed, as did integration vet for the HTTP package.

The [combined exercise](s39-dashboard-suite-2026-12-14.md#repeat-the-combined-check)
used a clean archive at `44e93a791` with only the OIDC fixture change from
`1fd436986`. Use a disposable cluster listening on IPv6 loopback
and a URL with the bracketed host `[::1]`. Idle, OIDC, account recovery
and snapshot recovery passed with Chromium and the race-enabled Go
binary. Each fixture reported schema and credential cleanup. An independent
query found zero extra non-system schemas beyond `public`. Both disposable
clusters stopped and their private directories were removed. The database
connection used IPv6. This exercise made no claim about the address family
used for browser TLS or a deployed identity provider.

## Independent receipt check

At `44e93a791`, 24 Node checks and six Python checks per interpreter
(3.9 and 3.12) passed. The Python checks include the simulated termination
and reap paths from the [cleanup review](s39-browser-cleanup-review-2026-12-14.md).
For a separate local concurrency test, start eight simultaneous
`publishCompletion` calls to the same absent path with distinct writer IDs
and 3,400 bytes of padding each. Read until the file appears and parse
that first successful read. Repeat 40 times with an empty destination.
Every first read contained the winning complete document. All 280 other
attempts returned `EEXIST`. After each round the single remaining file
had mode 0600 and one link. This checks visibility and duplicate refusal.
It does not establish crash durability or cleanup after forced termination.
