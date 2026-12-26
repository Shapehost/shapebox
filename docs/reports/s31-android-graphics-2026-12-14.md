# M6-04 Android viewer measurements, 14 December 2026

**M6-04 remains open.** The [managed driver](../../internal/androidacceptance/m604.go)
now measures how long it takes to confirm a swipe across all open viewers.
It also separates frame cadence from gesture pacing and excludes initial
viewer setup from the runtime CPU window.

The [source and fork checks](s31-android-fork-write-2026-12-14.md#final-source-readback)
cover simulated application persistence separately.

## Regression and verification

The [simulation](../../internal/androidacceptance/m604_test.go) uses a
40 ms frame read, a drag paced like the [RFB viewer](../../internal/androidacceptance/rfb.go)
with six 110 ms pauses, three solo swipes and two concurrent viewers.
On `8a367e98c` the new test failed. The old interval calculation included
the gap across each drag and the first CPU reading preceded viewer setup.

| Measurement | Before | Corrected simulation |
| --- | --- | --- |
| Swipe start to first matching frame | 3 × 700 ms | 3 × 700 ms |
| Successive frames within each swipe | 3 × 700 ms plus 3 × 40 ms | 3 × 40 ms |
| Wall time between runtime CPU readings | 4.34 s | 2.22 s |
| Swipe start to confirmation on both open viewers | Absent | 820 ms |

The last sample includes one gesture and two sequential frame reads per
viewer. A frozen viewer failed confirmation and produced no sample.
The driver also rejected a stale first frame and a confirming frame that
arrived one nanosecond after the UI timeout.

Go 1.27.3 on macOS ARM64 passed both package suites, vet and four focused
race tests with the following commands.

```sh
go test -count=1 -shuffle=on ./internal/androidacceptance ./cmd/android-acceptance
go vet ./internal/androidacceptance ./cmd/android-acceptance
go test -race -count=1 -shuffle=1797266900865078000 \
  -run '^TestM604(PacedSwipeMeasurementWindows|InvalidSwipeFrameTimes|PassingRunInstallsAppSetProvesDurableDataAndProfiles|IndependentFindingsDoNotSkipLaterSteps)$' \
  ./internal/androidacceptance
```

These synthetic timings establish measurement boundaries only. The
[installed procedure](../runbooks/android-managed-acceptance.md#reading-the-m6-04-measurements)
still needs a qualified node, the selected Android apps, real CPU and
viewer samples and verified app persistence through fork and resume.

## Attachment and upload evidence on 26 December

At `acfcfc284`, a simulated rate limit passed the user capacity check,
a four-viewer configuration reached the driver without a spare session,
and a passing app run omitted all four successful upload assertions.
The [driver](../../internal/androidacceptance/m604.go) now requires the
user pool refusal at attachment. The loopback client test distinguishes
ticket failures from attachment failures. The driver also rejects receipt
times outside the frame read and a changed upload transfer ID.

The Android driver, command, user client and stream pool suites passed.
Focused race tests covered the driver, client and HTTP API. Vet passed
with and without integration tags for the driver, command and client.
These tests use simulated devices. Follow the [installed procedure](../runbooks/android-managed-acceptance.md)
for actual viewer and package evidence.
