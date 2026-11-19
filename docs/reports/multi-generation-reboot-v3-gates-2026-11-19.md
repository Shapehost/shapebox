# Multi-generation reboot contract: version 3 types and refusal gates (2026-11-19)

Design: [docs/design/multi-generation-reboot-contract.md](../design/multi-generation-reboot-contract.md)
(#450; updated by the #459 review). Base: `codex/network-retention-integration` at
`46dd1171`.

This change implements **only** the open step 2 TODO of design §7: the version 3 wire and
on-disk data types, the set-validity rule, and the refusal gates. **Nothing accepts version 3.**
Every registration, inventory, retirement, preparation and collection path refuses it, on the
node and on the control plane, with the typed reason `reboot_registration_v3_unsupported`.
Version 1 and 2 bytes, hashes and behaviour are unchanged, and a golden generated on the base
revision proves it.

Steps 3 and later lift these gates one at a time. They still require the human security review
of design §9 (Q1–Q11).

- **No migration.** Design §5.1 puts the only migration in the step that first needs it, which
  is step 7. 0067 is still the latest migration, and the reboot-fence coverage classification
  does not change.
- **Not edited:** `docs/implementation-tracker.md`.
- **No lab access.**

## 1. What was added

### Data types (design §4.1, §4.6, §5.2)

| Artifact | v3 / v2 fields (all `omitempty`) | Where |
|---|---|---|
| `RecoveryRootRegistration` v3 | `OldGenerations []HostGeneration`, `OldGenerationsSHA256` | `internal/hostruntime/reboot_retirement.go` |
| `RecoveryGraph` v3 | `QualifiedGenerations` (replaces `QualifiedGeneration`), `UndeliveredTransitions` | same |
| `RecoveryGraphNode` | `Transition *RecoveryTransitionBinding` (v3 graphs only) | same |
| `RecoveryTransitionBinding` | `{OperationID, Kind, SourceGenerationSHA256, TargetGenerationSHA256, TypedSHA256}`; kinds are the §4.6 table's (`execution`, `resumed`, `predecessor_disposal`, `collection`, `cleanup`) | `internal/hostruntime/reboot_v3.go` |
| `RecoveryUndeliveredTransition` | `{owner, operation, checkpoint, prior_ownership_sha256, manifest_sha256}` (§4.5 step 4) | same |
| `RecoveryInventoryRequest` v3 | `OldGenerations`, `UndeliveredTransitions` | `internal/hostruntime/reboot_inventory.go` |
| `RebootRetirementCommand` v3 | `UndeliveredOperationIDs` (§4.5 step 5) | `internal/hostruntime/reboot_retirement.go` |
| `RebootCollectionCommand` v3 | `CleanedTransition *RebootCleanedTransitionBinding`; v3 has exactly one of three variants: retirement, cleaned-ordinary, cleaned-transition | `internal/hostruntime/reboot_collection.go` |
| `RebootFence` v2 (CP) | `OldGenerationsSHA256`, `Lineages`, `UndeliveredTransitions`; the `…-fence-v2` domain is reserved | `internal/machines/reboot_retirement.go`, `reboot_v3.go` |
| `RebootOwnershipClosure` v2 (CP) | `OldGenerationsSHA256`, `Lineages`, `Transitions`, `CleanedTransitions` | `internal/machines/reboot_ownership.go`, `reboot_v3.go` |

`RebootGenerationSetSHA256 = rebootHash("generation-set", set)` is a new domain. It is `""` for a
non-canonical set or a set of the wrong size, so it can never equal a single generation's digest.

**The CP inner records are provisional.** The inner fields of the closure-v2 and fence-v2
records (`RebootOwnerLineage`, `RebootTransitionClosure`, `RebootUndeliveredBinding`,
`RebootCleanedTransitionClosure`) follow §4.3–§4.5. Nothing writes them while the gates hold, so
steps 3b and 7 can still refine them before the first byte is persisted. The cleaned-transition
record path is left to step 6, as the design says (§4.6, "This document does not claim it").

### Set validity (design §4.1)

`rebootGenerationSetRefusal(anchor, set)` (`internal/hostruntime/reboot_v3.go:147`) is pure and
returns one reason per rule:

| Reason | Rule |
|---|---|
| `generation_set_size` | 2 ≤ n ≤ 4. **A one-member set is refused**: version 2 is its only spelling |
| `generation_set_member_invalid` | `rebootGenerationValid` for every member (rule 1) |
| `generation_set_not_canonical` | strictly ascending by digest (no duplicates) |
| `generation_set_missing_anchor` | the set contains `OldGeneration` |
| `generation_set_divergent` | members equal the anchor after `ValidateCheckpointTransitionDiff`'s clearing with `AllowCgroupRecreation=true` (rule 3: boot, machine ID, kernel, CPU, root and lane identity, filesystem, profile) |
| `generation_set_repeated_helper` | pairwise distinct helpers (rule 4, Q8) |
| `generation_set_lane_unbound` | `qualifiedLaneBinding` per member against the graph's fleet profile and lane directory (rule 2; graph-level, `rebootGraphGenerationSetRefusal`) |

The Q6 cgroup tightening is a CP rule (§4.3 rule 6), so it belongs to step 3b.

### Exactly one valid encoding (design §4.1, §5.2)

- A v1/v2 registration, graph, request, command or collection command that carries **any** v3
  field is invalid. The rule is `!= nil`, not "empty", so even `[]` is refused.
- A v1/v2 node with a `Transition` is invalid.
- A v3 artifact without a valid set is malformed, and its error is generic, not "unsupported".
  `DecodeRecoveryGraph` (strict, canonical) refuses non-canonical bytes and malformed v3 first.
  Only a well-formed v3 graph reaches the typed refusal.
- `Supersedes` and `MatchesRetirement` also compare `OldGenerationsSHA256`. For v1/v2 both sides
  are `""`, so this changes nothing today. It is what makes design §5.2's "a v3 registration
  cannot supersede or continue a v1/v2 one" true once the gates lift.

## 2. The gates (file:line)

Each gate is a single removable line or call. §4 names the test that its removal fails.

### Host DTOs (`internal/hostruntime`)

| # | Gate | Location |
|---|---|---|
| G1 | `RecoveryRootRegistration.valid` refuses a well-formed v3 (`wellFormed() && Version != 3`) | `reboot_retirement.go:381` |
| G2 | `RecoveryGraph.Valid` refuses a well-formed v3 graph | `reboot_retirement.go:227` |
| G3 | `DecodeRecoveryGraph` returns the typed refusal for a well-formed, canonical v3 graph | `reboot_retirement.go:635` |
| G4 | `RebootV3Refusal` (registration, graph) / `RebootRetirementV3Refusal` / `RebootCollectionV3Refusal` / `RecoveryInventoryRequest.v3Refusal`: the typed checks every entry point calls | `reboot_v3.go:64`, `:76`, `:85`, `:93` |
| G5 | a node `Transition` binding must name two set members (v1/v2 graphs carry no set, so no v1/v2 node can carry one) | `reboot_retirement.go:280` |

The retirement command, collection command, retirement result, preparation, collection repair
and collection execution DTOs all refuse v3 through `Registration.ValidFor` → G1/G2. A separate
gate in each of them would be masked by G1, which is the #459 lesson about overdetermined
refusals. So none was added, and the version 3 rules they own are tested directly
(`undeliveredOperationsBound`, `version3VariantValid`).

### Node entry points

| # | Entry point | Location |
|---|---|---|
| H1 | inventory core (`InspectRecoveryInventory`, and the retirement and collection executors' pinned inventories) | `internal/hostruntime/reboot_inventory_linux.go:219` |
| H2 | retirement executor (`RetireRegisteredRoot`, prepared commit) | `internal/hostruntime/reboot_retirement_executor_linux.go:80` |
| H3 | preparation (`RebootPreparationManager.Prepare`) | `internal/hostruntime/reboot_preparation.go:79` |
| H4 | collection executor (`CollectRegisteredRoot`) | `internal/hostruntime/reboot_collection_linux.go:38` |
| H5 | helper IPC server: retirement / preparation / collection (400 with the reason as body) | `internal/localhelper/runtime_reboot_retirement.go:36`, `runtime_reboot_prepared.go:38`, `runtime_reboot_collection.go:38` |
| H6 | helper IPC client: retirement / preparation / collection | `internal/localhelper/runtime_reboot_retirement.go:56`, `runtime_reboot_prepared.go:61`, `runtime_reboot_collection.go:59` |
| H7 | node agent, CP authority check before the helper is called: retirement / preparation / collection | `internal/nodeclient/reboot_retirement.go:60`, `reboot_prepared.go:27`, `reboot_collection.go:38` |
| H8 | registration producer (`reboot-inventory-inspect`) reports the typed reason | `cmd/reboot-inventory-inspect/main.go:105` |

H1–H4 run before any observation, lock, registry entry or journal write.

### Control plane (`internal/machines`)

| # | Gate | Location |
|---|---|---|
| C1 | `RegisterRebootRoot`: v3 registration or graph input, before any row (`ErrInvalid` class) | `reboot_retirement.go:69` |
| C2 | `loadRebootRegistration`: a stored v3 registration or graph, or a v2 ownership closure (`ErrConflict` class), before any command, fence or result decode | `reboot_retirement.go:128` |
| C3 | closure v2 branch of the stored gate | `reboot_v3.go:53` |
| C4 | `rebootFenceHash`: a fence v2 spelling has no digest (`""`), so it never equals a command's `FenceSHA256` | `reboot_retirement.go:43` |

Every CP reboot path either takes its registration as input (C1) or loads it through
`loadRebootRegistration` (C2) before it decodes anything else. That covers:

- `ConfirmRebootRoot`;
- `AdmitRebootRetirement`, including the replay and the predecessor;
- `AuthorizeRebootRetirement`, `AuthorizeRebootPreparation` and `AuthorizePreparedReboot`;
- `CompleteRebootRetirement` and `RebootRetirementReceipt`;
- `AdmitRebootCollection`, including the replay;
- `AdmitRebootCollectionRepair`, `AuthorizeRebootCollection`, `CompleteRebootCollection` and
  `RebootCollectionReceipt`;
- `loadCompletedRebootRetirement` and `validateRebootClosureProgress`.

The typed refusals unwrap to the error class the same input had before. HTTP status codes are
therefore unchanged (400 for input, 409 for stored rows).

## 3. Compatibility evidence

- **Golden v1/v2 bytes and hashes.** Commit `05eda7ef` adds
  `internal/hostruntime/testdata/reboot-v1-v2-encodings.json` and
  `internal/machines/testdata/reboot-v1-fence-closure.json`. Both were generated on the
  unchanged base, before any v3 field existed. They pin 21 host artifacts (canonical JSON plus
  domain hash) and the CP fence (bytes plus hash) and closures. The artifacts are:
  - registrations and graphs, v1, v2 lane, and v2 cleaned;
  - retirement commands and their graph-free hash, journal intents and results;
  - inventory requests;
  - v1 and v2 collection commands, with the owner subgraph, intent, result and authority.

  The test is unchanged in the feature commit and still passes (§5). The existing
  `TestRebootLegacyRoleBytesRemainUnchanged` also passes.

  The review added `testdata/reboot-v1-v2-wire-encodings.json`, generated on `05eda7ef` (the
  base plus the golden test only), with 9 more artifacts:
  - a v1 graph whose node carries a checkpoint manifest (the node struct gained a field right
    after `Manifest`), and its command;
  - the retirement receipt;
  - the v1 and v2 retirement execution envelopes;
  - the v1 collection execution envelope and the v2 cleaned collection execution envelope;
  - the v2 cleaned collection intent and inventory request.
- **Round trips.** Each pinned v1/v2 graph decodes through `DecodeRecoveryGraph` and
  re-encodes byte-identically, and so does each pinned registration through the strict decoder.
- **Existing suites** (§5) pass unchanged, including the #459 guards
  `TestTransitionGrantSigningRequiresLedgerRow` and
  `TestEveryMachineIncarnationIsOnAQualifiedGeneration`, the fence-grant race test, and
  `TestEveryMachineGrantChecksRebootFence`.

**Behaviour for v3 inputs only.** These were refused before and are still refused; the
response is now typed:

- helper IPC: a 400 with the reason, where preparation used to return 409;
- node agent: a typed error instead of "invalid recovery authority";
- inspector: `reboot_registration_v3_unsupported` instead of `invalid_binding`;
- CP HTTP (added in review): the same status and `error` code as before, plus
  `"reason":"reboot_registration_v3_unsupported"` in the JSON body. Every other error body is
  unchanged (`TestRebootV3RefusalReasonInBody`).

**Explicit null keys (review).** `encoding/json` decodes `null` (or `""`) for a v3 key into the
same zero value as an absent key, so validity cannot tell them apart. Two things hold instead:

- The canonical decoders (graph, journals) refuse those bytes.
- The strict decoders (helper IPC, node agent, CP ingress) decode them to exactly the original
  v1/v2 value, with its bytes and digest unchanged.

So a null key is never a second spelling of any stored row, journal or hash
(`TestRebootV3NullKeysAreNotASecondSpelling`). This is the property every existing `omitempty`
reboot field already has, `cleaned_owner` among them.

**Lenient JSON reads.** A stored v1/v2 row is read with lenient `json.Unmarshal`. Such a row
that carried a v3 key would now be invalid, where before the key was silently ignored. No real
row can carry one: every stored registration and graph is `json.Marshal` of a value that
passed `ValidFor`.

## 4. Tests

| Test | Kind | Pins |
|---|---|---|
| `TestRebootV1V2EncodingsGolden`, `TestRebootV1FenceAndClosureGolden` | unit | v1/v2 bytes and hashes are those of the base revision |
| `TestRebootV3RefusedEverywhere` | unit | well-formed v3 fixture (`wellFormed`, `boundTo`, undelivered list and collection variant all hold), then G1–G4 each refuse it; per-artifact typed reasons |
| `TestRebootV3GenerationSetValidity` | unit | the set-validity table, lane binding, the #459 transition pair as a valid set, root generations never members, the set digest domain |
| `TestRebootV3ExactlyOneSpelling` | unit | one-member v3 malformed (not typed); every v3 field refused in v1/v2 artifacts |
| `TestRebootV3StructuralRules` | unit | v3 graph rules for transition bindings and undelivered claims (owner, never routed, no node path contains the op id, one per owner); exact `UndeliveredOperationIDs`; the collection variant rules |
| `TestRebootV3StrictCanonicalDecoding` | unit | strict decode (unknown nested fields refused), byte-identical round trip of every v3 type, non-canonical v3 graph bytes refused before the gate |
| `TestRebootV3ContractGolden` | unit | pins the well-formed v3 contract the PostgreSQL test uses |
| `TestRebootFenceV2HasNoDigest`, `TestRebootCPV3GateClasses` | unit (machines) | C3, C4; refusal classes |
| `TestRebootV3RefusedAtHelperBoundary` | unit (localhelper) | H5, H6: no generation observation, no helper request |
| `TestRebootV3AuthorityRefusedBeforeHelper` | unit (nodeclient) | H7: helper never called, no completion or prepared-authorize request |
| `TestRebootV3RefusedAtEveryCPCallSite` | PostgreSQL 16.15 | C1 at the real `RegisterRebootRoot` (no row written); C2 at all 14 real entry points after real v1 history, with no state change; v3 graph and v2 closure variants; restoring the rows clears every refusal |
| `TestRebootV3RefusedByHostExecutors` | Linux root | H1–H4 on a real retained lane root, with a v3 contract derived from that root's real inventory (asserted well-formed); the root, registry and locks are byte-for-byte unchanged; the v2 inventory is unchanged afterwards |
| `TestInspectorReportsTypedV3Refusal` | Linux root | H8: typed reason, no graph artifact |

**Why the stored rows are emulated.** No real path can store a v3 registration, because C1
refuses it. The PostgreSQL test therefore drives real v1 history first: register, confirm,
fence, complete, a fresh registration, and an admitted collection. Only then does it rewrite the
stored JSON with triggers disabled (`session_replication_role=replica`). The test says why, and
then shows that restoring the rows removes every refusal.

## 5. Mutation checks

Each production gate or rule was disabled on its own, with `git apply` of a one-line patch,
and the named test was run. **All 38 mutations were killed by a test failure**: none survived,
and none was a build failure.

The first sweep had one survivor. The old `g.Version != 3` clause on node transition bindings
was masked: any v1/v2 graph that passes `validGenerationRole` has no set, so no binding can
name a member. Commit "Drop the masked version clause" removed that redundant clause. The
single remaining rule is M12, which is killed.

| # | Gate / rule | Mutation (disable…) | Failing test |
|---|---|---|---|
| M01 | G1 | registration valid gate | `TestRebootV3RefusedEverywhere` |
| M02 | G2 | graph Valid gate | `TestRebootV3RefusedEverywhere` |
| M03 | G3 | decoder typed branch | `TestRebootV3RefusedEverywhere` |
| M04 | G4 | gate registration line | `TestRebootV3RefusedEverywhere` |
| M05 | G4 | gate graph line | `TestRebootV3RefusedEverywhere` |
| M06 | G4 | gate retirement command line | `TestRebootV3RefusedEverywhere` |
| M07 | G4 | gate collection command line | `TestRebootV3RefusedEverywhere` |
| M08 | G4 | gate inventory request line | `TestRebootV3RefusedEverywhere` |
| M09 | rule | v1v2 registration without set | `TestRebootV3ExactlyOneSpelling` |
| M10 | rule | set minimum size | `TestRebootV3GenerationSetValidity` |
| M11 | rule | v1v2 graph without set | `TestRebootV3ExactlyOneSpelling` |
| M12 | G5 | node transition binding rule | `TestRebootV3ExactlyOneSpelling` |
| M13 | rule | v1v2 command without undelivered | `TestRebootV3ExactlyOneSpelling` |
| M14 | rule | v1v2 collection without cleaned transition | `TestRebootV3ExactlyOneSpelling` |
| M15 | rule | v0v2 request without v3 fields | `TestRebootV3ExactlyOneSpelling` |
| M16 | rule | set divergence rule | `TestRebootV3GenerationSetValidity` |
| M17 | rule | set repeated helper rule | `TestRebootV3GenerationSetValidity` |
| M18 | rule | set anchor rule | `TestRebootV3GenerationSetValidity` |
| M19 | rule | undelivered path absence | `TestRebootV3StructuralRules` |
| M20 | rule | set lane binding rule | `TestRebootV3GenerationSetValidity` |
| M21 | H1 | inventory core gate | `TestRebootV3RefusedByHostExecutors` |
| M22 | H2 | retirement core gate | `TestRebootV3RefusedByHostExecutors` |
| M23 | H4 | collection core gate | `TestRebootV3RefusedByHostExecutors` |
| M24 | H3 | preparation gate | `TestRebootV3RefusedByHostExecutors` |
| M25 | H5 | helper server retirement | `TestRebootV3RefusedAtHelperBoundary` |
| M26 | H6 | helper client retirement | `TestRebootV3RefusedAtHelperBoundary` |
| M27 | H5 | helper server collection | `TestRebootV3RefusedAtHelperBoundary` |
| M28 | H6 | helper client collection | `TestRebootV3RefusedAtHelperBoundary` |
| M29 | H5 | helper server preparation | `TestRebootV3RefusedAtHelperBoundary` |
| M30 | H6 | helper client preparation | `TestRebootV3RefusedAtHelperBoundary` |
| M31 | H7 | node retirement | `TestRebootV3AuthorityRefusedBeforeHelper` |
| M32 | H7 | node preparation | `TestRebootV3AuthorityRefusedBeforeHelper` |
| M33 | H7 | node collection | `TestRebootV3AuthorityRefusedBeforeHelper` |
| M34 | C4 | fence v2 hash gate | `TestRebootFenceV2HasNoDigest` |
| M35 | C3 | closure v2 stored gate | `TestRebootV3RefusedAtEveryCPCallSite` |
| M36 | C1 | RegisterRebootRoot gate | `TestRebootV3RefusedAtEveryCPCallSite` |
| M37 | C2 | loadRebootRegistration gate | `TestRebootV3RefusedAtEveryCPCallSite` |
| M38 | H8 | inspector typed reason | `TestInspectorReportsTypedV3Refusal` |

M01–M20, M25–M34 and M38 are unit or Linux-root runs. M35–M37 ran against PostgreSQL. M21–M24
ran as privileged root.

## 6. Runs

All runs used `golang:1.27.3` with the source streamed in and `GOCACHE` on a volume. No lab
access was used, and every Docker run was made while the lab gate read "open".

- **PostgreSQL 16.15** (tmpfs 1150 MiB, `max_wal_size=96MB`, `-p 1`): the full
  `internal/machines` integration suite on `bf085edd` (before the rebase). **329 passed,
  2 skipped, 0 failed** (579 s). The new CP gate tests also passed under `-race`.
- **Linux root** (privileged, 2048 MiB exec `/root` tmpfs, `TMPDIR` on it, PID counter
  advanced). The pattern was `TestReboot|TestRecoveryInventory|TestRetainedRecoveryFleet|TestOwnerLock|TestTransition|TestCheckpointTransition|TestMultiGeneration`
  over `internal/hostruntime`: **198 passed, 5 skipped, 0 failed** (506 s). `cmd/reboot-inventory-inspect`
  passed all 4 tests, including `TestInspectorReportsTypedV3Refusal`.
- **Unit:** `internal/machines`, `internal/localhelper`, `internal/nodeclient`,
  `internal/httpapi` and `cmd/reboot-inventory-inspect` pass, as do the hostruntime v3,
  golden and transition-phase guards.
- **Static checks:** `go build ./...`, `go vet ./internal/... ./cmd/...`,
  `go vet -tags integration ./internal/machines` and `gofmt -l` are clean.
- **Rebase:** the base moved to `92d1a24f` (#457, #460–#462: relay brokers, M3 teardown, lab
  report). No file overlaps with this change. After the rebase, build, vet and the unit suites
  of every touched package were re-run and pass.

## 7. Follow-ups (not in this PR)

- **Step 3a/3b** must lift G1/G2 and H1 only for G4 helper-upgrade peers. It must also:
  - add completeness, `generation_unqualified` and the Q6 cgroup rule on the CP;
  - fill closure v2 (C2 keeps refusing until then);
  - follow the B4/B5/closure refusal order recorded in §7.
- **Q1–Q11** human security review before any step 3+ work.
