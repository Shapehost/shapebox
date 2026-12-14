# Dashboard-only certificate reload on Linux ARM64

The [native Compose run](evidence/s10-dashboard-renewal-2026-12-14.json)
at `58b34c459` passed two different restart checks on 14 December.
The [earlier run](s10-compose-arm64-2026-12-14.md) established recreation
on retained volumes. The [driver](../../scripts/lab/compose_acceptance.py)
now also checks the operator's in-place restart procedure.

After certificate renewal the dashboard continued serving its old leaf.
The driver restarted only the control plane with `restart --no-deps control-plane`.
The dashboard kept its container ID and changed its start time. PostgreSQL
kept both its ID and its start time. The three volume identities were unchanged.
HTTPS readiness passed, the served leaf matched the new export exactly
and the existing session returned the same user and project. The driver
then recreated both services and repeated those checks with new container IDs.

The run used the [offline scratch build procedure](s10-compose-readiness-2026-12-14.md#native-arm64-rerun)
with a clean archive at the revision above, the same CA bundle digest
and the [inventoried PostgreSQL image](rel12-compose-postgres-2026-12-14.md).
Only the dashboard was published on loopback port 38443. All pre-existing
running container pairs survived. After successful teardown, independent
Docker label queries found zero project containers, inspection containers,
networks or volumes. The temporary image and private state were removed.

All 19 [driver tests](../../scripts/lab/test_compose_acceptance.py)
passed under Python 3.9 and 3.12. Negative cases include a replacement
dashboard, unchanged start time, a database restart, volume drift, a stale
certificate and session loss. The developer still renews manually and
refreshes client trust. The key stays unchanged. Automatic rotation,
browser interaction, production trust and native AMD64 remain unverified.
