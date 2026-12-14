# Administrator forms on native ARM64 Compose

The [acceptance receipt](evidence/s10-browser-compose-2026-12-14.json)
records a complete run at `69384fe17` on 14 December. Chromium
151.0.7922.34 used the actual setup and login forms at
`https://localhost:38443`. No cookies were handed to the browser.

The [fixture](../../cmd/shapebox/testdata/standalone_admin.mjs) opened
two independent browser contexts. Setup created the first administrator
and project. Both contexts loaded the owner role and empty node inventory.
Changing the password signed out the first context. Refreshing inventory
in the second returned HTTP 401 and cleared the workspace. The replacement
password worked. Logout returned HTTP 204 and the next session check
returned HTTP 401. Page requests outside the loopback origin were blocked.

The [driver](../compose-acceptance-driver.md) then logged in separately
over HTTPS with the replacement password. This API session survived both
the [dashboard-only certificate reload](s10-dashboard-renewal-2026-12-14.md)
and recreation of both services. The browser contexts had already closed.

The image used the same offline scratch build procedure as the earlier
reload run with a clean archive at the revision above. The driver verified
the served certificate against its export before launching the browser.
Chromium trusted the exported public key for this process. No system
trust was installed. Both Python 3.9 and 3.12 passed all 20 driver tests.

The temporary project retained no volumes. Independent label checks found
no project containers, inspection containers, networks or volumes. The
private files and image were removed and prior running containers survived.
Native AMD64, external identity, public TLS, node and guest acceptance
remain separate.
