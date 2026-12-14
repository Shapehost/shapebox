# S39 paired drain and frozen layout guard, 14 December 2026

At `1a2ceab82502c6b32372fe960ca617b96cd5eb70`, the historical layout
guard and the Linux paired drain reader pass together. This is local
fixture evidence only. No installed system was changed or qualified.

## Guard

After the paired reader change in `9479f1a8b`, the guard identified six
unreviewed references. The reader now pins the current fixture profile
directory and two service unit names as literals. It retains the historical
layout and writer unchanged. Only the paired reader may use the two
additional runtime types to decode transition evidence and the recovery
sentinel to verify the exact refusal. The guard checks for stale entries.

Both commands passed on Darwin arm64 with Go 1.27.3.

```sh
go test -count=1 -run '^TestHistoricalToolsTakeNoLiveName$' ./internal/legacylayout
go test -race -count=1 ./internal/legacylayout
```

In a disposable archive, the focused guard rejected all six deliberate
violations in a single run. Three were references to
`serviceinstall.TeardownConfigRoot`, `serviceinstall.NodeUnitName` and
`serviceinstall.HelperUnitName` in the paired reader itself. The others
were references to `hostruntime.TransitionCleanupResult`,
`hostruntime.HostGeneration` and `hostruntime.ErrRecoveryRequired` in
a separate test file in the same historical package.

## Linux replay

Follow [the paired fixture recipe](s39-linux-guards-2026-12-14.md#reproduce-the-paired-test)
with the current archive set to `1a2ceab82502c6b32372fe960ca617b96cd5eb70`
and only the reader set to `-test.count=2`. Keep the old archive pinned
to `209328d6618d8d6483592f865946e9ef4307084a`. Both writers passed in
a disposable, network-disabled Linux arm64 container at effective group
61002. The reader passed twice for each of `m3-20261118` and
`m3-20261119`, for four passes of each subtest.

All five drains refused the pre-rename history with the recovery sentinel.
The current store passed the fixture plan and apply. A malformed typed
publication record and a missing shutdown intent each caused plan refusal.
The checkpoint-only verifier does not read shutdown records and is exempt
only from that second refusal. Restoring each fixture restored success.
The container and temporary archives were removed.
