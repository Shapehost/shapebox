# Qualified generation and observed fleet-root relationship

The original installed helper observes its qualification lane after `EnableQualificationLane`; the same generation is used by CP admission and runtime grants. The retained root is a different directory. Neither rewriting the accepted generation nor inventing a historical base generation is valid.

The bounded read-only contract now distinguishes these identities explicitly:

| Layer | Legacy direct-root contract | Qualification-lane contract |
| --- | --- | --- |
| Inventory request | Version omitted/0 or1; role omitted or `fleet_base` | Version2 and `GenerationWorkspaceRole: qualification_lane` |
| Graph | Version1, original `old_profile_sha256`, no role/new fields | Version2, role `qualification_lane`, exact `qualified_generation`, explicit `fleet_profile_sha256`; old profile field absent |
| Registration | Version1, omitted role; old generation workspace equals registered root | Version2 with matching role and exact graph-qualified generation; lane directory equals qualified workspace; observed base root remains separate |
| Command/result descriptions | Version1 matching registration | Version2 matching registration/command |

Version1 encoding and validation remain unchanged. Version/role mismatches, implicit downgrade, unknown roles, omitted lane identity and mixed old/new profile fields refuse. Registration is still an unsigned description; none of these DTOs authorize execution or accounting release.

The production lane derivation is now a shared pure helper used by both `laneWorkspace` and the read-only relationship validator. It changes serialized Workspace to `<base>/qualification` and PersistentNetworkMode to `restricted_ipv4_egress`; private networking fields remain nonserialized. The relationship requires that exact derived profile hash, qualified runtime shape and all executable/image artifact digests, and the captured qualification directory's exact device/inode. Its complete accepted HostGeneration remains unmodified, including boot, machine identity, kernel/CPU, helper digest, delegated cgroup, resource envelope and policy fields. Existing qualification intent/receipt validation compares against that exact generation, not a reconstructed base. Warm suspend/resume/collection source hashes continue to equal the accepted qualified hash.

The base profile and root descriptor are independently supplied and observed context. Their canonical hashes are included in the graph/registration, along with fleet/owner/qualification directory identities. The root must be on the same captured filesystem/device, but its inode is not represented as previously CP-authenticated. Replacing the observed root changes its descriptor/graph hash; the inspector still reopens and revalidates all named ancestors and payloads. This relationship is not proof of a previously missing historical PID-to-binary link, a new host's identity, or permission to retire resources.

The fixture `internal/hostruntime/testdata/reboot-qualified-lane-442922.json` contains only the original public profile, exact accepted HostGeneration/hash and observed root device/inode, plus the private source-evidence file's SHA256. It omits credentials, complete CP rows, commands and guest output. All4accepted qualifications had the same generation;32incarnations and30checkpoints were independently cross-checked by the controller. The fixture demonstrates the actual distinct qualification inode137292502 and observed base inode201929170 without rewriting the accepted generation.

Validation includes the captured-generation structural relationship, wrong role/version/profile/artifact/boot/host/cgroup/directory negatives and a full protected warm-checkpoint reader fixture whose source hashes use the exact generated qualification receipt. Actual Linux-root execution and actual retained-root diagnostic are separate acceptance gates; neither is implied by native tests or fixture construction.

## Exact-source verification

Source `5350075bad48d20140a76a3405b95d040e6014eb` passed11selected top-level suites under actual Linux root: qualification replay, the protected warm lane-qualified reader (1.42s), captured CP binding, cross-binding negatives, legacy hash compatibility, and existing completed qualification/pool/directory tests. No skips or failures were reported. Test binary SHA256 `fe31ce93093b559bd7df7ebaca0f4abbe223db8424d94eac4654d151c800b8d8`; selected public fixture SHA256 `fe8cda81c9a57edb4225aa834196b0eda41865d99e7f4f623723c3e8a1e3fb72`. Existing containers were preserved and only the owned test container removed. Native focused race tests passed (1.516s), broader structural/lane replay race tests passed (1.567s), and Linux vet/static builds passed.

The controller's private actual-input draft was locally decoded and validated structurally without filesystem inspection. Go canonical qualified generation hash remained `765587d820d2e2fc7df696baeacd5f5f9b68ea87f38ec7a5fcf5f2449ec4665f`, and separate base profile hash remained `50039ecfc92d9fa61b90d56d9e113189fc28f29a4629ab38b86b654be1429f62`, with2original CP owner claims. This input check and the Linux fixture tests do not establish actual retained-root completeness. Actual diagnostic invocation remains pending controller review/execution; no holds or journals were changed.

## Actual retained-root diagnostic

After review, the controller invoked the pinned `5350075` diagnostic against the original retained root using the independently captured version2 request (SHA256 `e2eac8d478f3308362641d98a732c81753f9dd0759a7afd0568d98edc6201e28`). The tool returned exit1 and `status: refused`, reason `unsupported_object_or_byte_bound`, at the original owner's jailed `root/dev/net/tun` device node. Its bounded stdout SHA256 was `3dd1f13f9ce0fba6052faa8f0b210208d773c12d8115011ed020f24ccf9c81df`; stderr was empty. The actual observation occurred2026-11-15T17:42:23UTC.

This is an actual diagnostic refusal, not complete inventory acceptance or an assertion that a device/socket is live or dead. No recovery journals, holds or resources were changed. The next reader slice must represent known nonregular objects explicitly, using no-follow metadata only and exact retained owner/jail bindings. It must classify before opening entries, never open device/socket objects, and never skip unknown objects to manufacture a complete graph. Exact observed UID/GID/mode/rdev/inode metadata and production creation semantics are required before choosing the supported policy.
