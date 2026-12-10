# Renewal allow-probe retry: lab02 acceptance (PENDING)

**Status: pending. Not run.** This is a lab02 step for the release after
REV_S3. It needs that release installed fresh on lab02 with the opt-in, and
the coordinator's go for a lab window. Nothing here may run on lab02 before
then, and nothing here runs on the REV_S3 install (A3/B3), whose smoke
profile does not opt in.

Design: [renewal smoke allow-probe retry](../renewal-smoke-probe-retry.md)
§7, "Lab acceptance". Operator view:
[a retried allow probe](../operator/nodes.md#a-retried-allow-probe).

## What it shows

The retry's counter precondition (§4.1, guard 2) refuses every retry if the
qualified guest image's allow probes themselves move a drop counter of either
claim table. The unprivileged runner cannot fault the real nft and
Firecracker path, so only lab02 can show that the counters stay quiet. Two
checks:

1. **Normal case.** N consecutive renewals on the opted-in install: each is
   accepted, and no receipt carries `allow_retry`. The receipts' shape is
   otherwise the REV_S3 shape (same evidence keys).
2. **Quiet counters.** Each of those renewals' smokes logs exactly one helper
   event with `"outcome":"not_needed"` and **no** `changed_counters` (and no
   `counters_unavailable`). That is the field evidence that precondition 2 is
   usable.

N is the coordinator's number; the design's lab acceptance names N renewals
with an empty list. A deliberate egress block during a renewal (§7, item 2)
is **not** part of this item; it needs its own runbook decision.

## Preconditions

- The control plane is the release after REV_S3 (upgraded first,
  [upgrade](../operator/upgrade.md#node-services)).
- lab02 has a fresh install of the same release whose pinned
  `smoke-profile.json` sets `"qualification_allow_probe_retry": true` and
  `"restricted_network": true`.
- The node is Ready and renewing (one challenge about every 15 minutes).
- Only read-only commands below. No helper or node restart, no
  `qualification-recover`, no change to the guest image, the profile or the
  network policy.

## Steps (read-only)

1. Record the window start: `date -u +%FT%TZ`.
2. Wait for N renewals to be accepted. For each, the node agent logs no
   `Qualification accepted after allow-probe retry` line.
3. Read the helper's retry events for the window:

   ```sh
   journalctl -u agents-cloud-helper.service --since "$SINCE" -o cat \
     | grep '"event":"qualification_probe_retry"'
   ```

   Expected: one line per renewal smoke, each
   `{"version":1,"event":"qualification_probe_retry","operation_id":"<challenge id>","outcome":"not_needed"}`.
4. For each renewal's challenge ID, read the receipt
   (`node-agent smoke-inspect`, or `observe-qualification.sh` once its pins
   PR adds `allow_retry=`): `success=yes`, no `allow_retry`.
5. Record the counts in the window report: renewals, `not_needed` events,
   events with `changed_counters`, receipts with `allow_retry`.

## Pass and stop rows

| Observation | Result |
| --- | --- |
| N accepted renewals, N `not_needed` events with no `changed_counters`, no `allow_retry` | pass |
| Any `not_needed` event with `changed_counters` | **stop**: the allow probes move a counter; name the counters in the report. The retry would be refused on that image; the coordinator decides (guest image, policy, or SEC-59's `icmp_error_drops`) |
| Any `counters_unavailable` | stop: a counter read failed or exceeded its 500 ms bound; report it |
| A renewal with an `allow_retry` record or a `refused` event | not a failure of this item: an allow probe failed during the window. Report the event and the record; the count of quiet renewals restarts |
| A renewal not accepted | stop and follow [nodes](../operator/nodes.md#qualification-awaiting-explicit-recovery); read the helper event first |
| No `qualification_probe_retry` event at all | stop: the opt-in is not in effect (check the installed profile pin) |

## Related

- [SEC-59](../security/findings-register.md#sec-59) (shared deny counters)
  is fixed in source by [#894](https://github.com/Shapehost/shapebox/pull/894)
  on the integration branch, not in REV_S5; this item bounds how often the
  retry is usable, not that residual.
