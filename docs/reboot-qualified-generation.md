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
