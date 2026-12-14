# S12 · Certificate rotation across client restart, 14 December 2026

At `84d424d4bcf0d69ec4819c60f43eccb1044fd350`, the
[new integration test](../../internal/httpapi/nodeclient_liveness_integration_test.go)
connected the actual node client and control-plane handler over TLS 1.3
on Linux ARM64. The fixture generated a private test CA, issued a ticket
through the enrollment store and redeemed it through the API. Subsequent
heartbeat, rotation and acknowledgement requests used verified client
certificates. PostgreSQL 16.16 ran on a private Unix socket.

The fixture replaced one HTTP 200 response with a 503 after the handler
committed. It then closed and reopened the client from its private state
directory. Each case kept one rotation receipt, two certificate records
and one rotation audit event. Reopening required no network requests.

| Replaced response | Before retry | Observed outcome |
| --- | --- | --- |
| Rotation | No change | The persisted CSR and key recovered the original response. Acknowledgement succeeded. The next heartbeat reached sequence 2. |
| Acknowledgement | No change | The installed certificate completed the retry. No further rotation was due. The next heartbeat reached sequence 2. |
| Rotation | Revoke during overlap | The old certificate received the typed revocation on retry. The receipt remained unacknowledged. |
| Acknowledgement | Revoke after acknowledgement | The new certificate received the typed revocation on retry. The existing acknowledgement remained committed. |

Both revoked clients recognized a permanent refusal. Their later heartbeat
and rotation attempts failed locally, and a second reopen returned
`ErrNodeRevoked` without another request. The stored sequence stayed at 1.

## Scope and reproduction

The Linux tests passed three times under the Go 1.27.3 race detector.
The build used vendored local dependencies and the cached Go image. The
run used an isolated PostgreSQL container without external networking
or Linux capabilities. The only host mount was a read-only test binary
directory. The race binary had SHA-256
`8db648edd25d0d3399243766068f4ef3aec9fab00bade180fca67163cb41ad85`.
The client journal requires Linux `openat2`. Set
`SHAPEBOX_TEST_DATABASE_URL` to a disposable database before running.

```sh
go test -race -count=3 -tags integration -run '^Test(NodeClientRotationRestartAndRevocation|EnrollmentHTTPRequiresMTLSAndRevocation)$' ./internal/httpapi
```

On Darwin ARM64 with a separate socket-only PostgreSQL 16.16 instance,
all four enrollment tests also passed three times. They cover competing
host generations, replay and heartbeat ordering, overlap expiry while
waiting for a lock, and upgrade invalidation.

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m -run '^Test(RotationFencesCompetingHostGenerations|RotationReplayOverlapAckAndSequence|OverlapExpiresDuringNodeLockWait|UpgradeHeartbeatInvalidation)$' ./internal/enrollment
```

This tests a client reopen within one process. It leaves service manager
restart behavior, installed node revocation and host reboot evidence open.
No installed credentials, guest or helper were used.
