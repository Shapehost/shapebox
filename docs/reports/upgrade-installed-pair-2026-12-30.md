# INS-01 installed release observations on 30 December 2026

**A test-signed R1 ran successfully. The R2 candidate passed verification
and remained outside the installed release directory.** The signed
compatibility declaration prevents automatic rollback. This run checked
the refusal before any upgrade intent. INS-01 remains open.

## Release inputs

Both Linux amd64 archives were built twice and checked independently
against the same test publisher. The public bootstrap verifier checked
R1 before the companion CLI ran. See the [signed pair procedure](../testing/upgrade-installed-helper.md#check-a-signed-test-pair)
for the inputs. These test builds use schema 118 and epoch zero. They
are unsuitable for production.

| Input | R1 | R2 |
| --- | --- | --- |
| Version | `v0.0.0-ci` | `v0.0.0-ci.2` |
| Source commit | `3f062d6fa0155e32940aa0730a8934d06934ec05` | `550ccac044d845ac86f6a4b53d69d7e8fd41adb7` |
| Archive SHA-256 | `137c0cd02918c65f4b9bbcc41de8482a154dcea6d8111bb82a927578ced9cac4` | `d7e466d0aa9a30e9dd2c1cc31b846761cb74fff3591e13c2bfbec0d4d2a983b1` |
| Node agent SHA-256 | `d170560dd653157ec3fc87de5bb0bc62863916e815ad0fdc699c80eb0922b1be` | `ca412e22d182ea9229a55c36b0ec9ef3ba0fa5db5832900c057caf269051ab24` |

## Installed observations

Each disposable Ubuntu 24.04 systemd guest used nested KVM, an XFS data
volume and a private control plane with PostgreSQL 16. The smoke profile
reserved one CPU, 768 MiB of memory and 768 MiB of disk. The revised
planner refused a mismatched reserve before creating a plan. The
original signed R1 CLI applied its own matching plan.

The first two observations of the delegated helper failed. The helper
cgroup and its three children had UID 0 and GID 61002. The parent
freezer request and acknowledgement files had UID and GID 0. The
updated observer accepted that directory layout while retaining the
separate control-file checks. The next guest at `c508cda22b4f2d32312b4ffc546a5418449a8744`
passed the service observation and rejected changes to the agent and
generation pins at the intended comparisons.

The signed pair rehearsal at `550ccac044d845ac86f6a4b53d69d7e8fd41adb7`
verified all 16 receipt fields for each release. The CLI rejected both
archives with the minimum epoch raised to one. The projected R2 unit
files and preflight matched R1 with only the agent digest changed.
Projecting back to R1 recovered the exact original plan bytes.

## Pre-intent checks

The initial certificate lookup mistakenly required a stored Ready state.
The enrollment table holds `Validating` for the live node. The corrected
rehearsal used a new guest and checked Ready through the authenticated
API before and after the probe. It independently matched the consumed
enrollment and active public certificate in the database.

The instrumented test at `0b96a63d10c8f16ab07a26e952cf9527411d28c8`
passed all four checks. It validated the certificate, expiry, runtime
trust, host snapshot, helper generation, service identities and held
fleet lock. It extracted R2 to a separate disposable directory, streamed
its agent through the production digest check and verified that the
installed executable and destination were unchanged. A changed
certificate fingerprint, review digest, candidate source or archive pin
failed its comparison. Both signed rollback floors were R1. The
production rollback decision still required retaining state because
R2 declares `helper_start_writes_state=true`.

Heartbeats advanced from 1 to 2 to 3. The original R1 plan replayed
without a service restart. Both services and the test control plane
stopped. The VM powered off and its disposable disks were removed.

| Reviewed item | SHA-256 |
| --- | --- |
| Pair review | `8c4781506789c54a055b51b08162f255e1201e82277fdc16bbafb17881ecafa6` |
| Test executable | `bda28c3a1604abc00e0e6e33bafd5086c5014867f88f2106fac2130aecaa8520` |
| Final VM result | `96766975a0e1034a0e507cd1b62833fc5b8936638a22253a54932979303a027c` |

## Outstanding work

The controls above are point-in-time samples. The [upgrade design](../design/node-service-upgrade.md)
still requires an authenticated first grant, continuous ownership,
interruption and recovery tests, and an independently confirmed outcome.
No candidate was installed, launched or rolled back here. No production
signing or release decision follows from this rehearsal.
