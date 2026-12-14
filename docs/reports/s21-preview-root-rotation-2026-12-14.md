# S21 preview TLS root rotation, 14 December 2026

The [loopback fixture](../../cmd/control-plane/previewcert_trust_test.go)
passed three race-enabled runs on macOS ARM64 with Go 1.27.3. The test
used a clean export of `3ce2ce8cd` with the fixture from `a8e569510`.

```sh
go test -race -count=3 ./cmd/control-plane -run '^(TestPreviewTrustedRenewal|TestSEC74.*)$'
```

Two generated names under `apps.preview.test` reached the same loopback
listener. Each successful TLS 1.3 connection verified the hostname,
three-certificate chain, expected leaf and expected trust anchor without
session resumption. A mismatched key left the original chain available.
A subsequent valid renewal replaced the leaf and intermediate.

| Client trust | Before the root change | After the root change |
|---|---|---|
| Original root | Verified | Unknown authority |
| Both roots | Verified through the original root | Verified through the replacement root |
| Replacement root | Unknown authority | Verified |

The fixture creates both roots in memory and loads the replacement chain
on the running listener. No shared trust store, public DNS or operator
certificate was needed. This checks fresh client connections only. The
[public deployment checks](../runbooks/preview-domain.md#qualification-evidence-still-required)
still require an operator-selected site, real DNS, browser and renewal evidence.
