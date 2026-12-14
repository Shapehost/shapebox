# BRW-80 journal recovery after process exit

On 2026-12-14 the four Linux process interruption cases passed 20 times each.
The complete guestfilestream package also passed once. The test binary was
built with Go 1.27.3 for Linux ARM64 with CGO disabled and run in a local
Alpine 3 container with networking disabled and a disposable tmpfs.

The test seeds a truncated final `commit.json`. A separate test process opens
the journal and exits directly from the recovery hook, bypassing Go defers.
The parent checks the exit status and the journal before opening another
agent epoch. Both interruptions leave the torn entry in place.

| Exit point | Observed evidence before retry |
| --- | --- |
| After evidence file sync, before rename | One pending evidence file |
| After evidence directory sync, before moving the torn record | One final evidence file, reused byte for byte on retry |

After each interruption, two commit attempts returned the expected typed
refusal. Quarantine contained the original torn bytes and one evidence record
without scratch files. The staged case retained its payload and published
nothing. In the case with a published file and missing receipt, the journal
remained held, published bytes stayed intact and another transfer succeeded.

Reproduce on Linux with Go 1.27.3.

```sh
CGO_ENABLED=0 go test ./internal/guestfilestream -run '^TestRecoveryProcessInterruptedTornCommit$' -count=20
CGO_ENABLED=0 go test ./internal/guestfilestream -count=1
```

This covers process exit on a running kernel. Power loss, installed guest J2
and installed operator repair remain unverified here. The test performs no
release or repair and changes no recovery policy.
