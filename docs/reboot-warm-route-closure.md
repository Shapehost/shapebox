# Warm route closure matches the production alias

The actual retained-root diagnostic `5c571e2` passed nonregular metadata classification but refused `warm route closure`. The mismatch was the `RestoreManifestSHA256` field: production `PersistentFleet.Resume` clears it on a warm alias, whereas the original reader and synthetic warm fixture expected it to contain the checkpoint manifest hash. That field describes imported restore ownership, not a same-owner warm resume.

The controller captured32retained fleet route records read-only. Local Go validation checked each raw record SHA256 and typed route, then compared30CP warm ResumeResults against their commands, route command hashes/owners and suspended manifest hashes. All passed; all32route records omitted the disputed field. The private capture SHA256 was `994eaeeb09f29dae94142df120118a3725e36c79e1e727752e1736513e3eb021`. No private CP dump or complete route capture is committed.

The reader now requires an empty restore-import field for a warm alias. It still requires the completed exact ResumeResult, retained source SuspendResult, equal resume/source manifest SHA256 and exact route command hash. Owner/profile/runtime-shape checks remain unchanged. A nonempty field, even one equal to the warm checkpoint manifest hash, is rejected rather than ignored.

A shared pure `warmResumeRoute` constructor extracts the existing production assignments without changing runtime behavior. Both the writer and the filesystem fixture use it, preventing the fixture from inventing a different route shape. The native test verifies operation/hash replacement, clearing of the import field, source immutability and preservation of every other fleet-entry field. The protected warm-reader regression corrupts only that field, checks refusal, restores the exact bytes and checks acceptance again.

Native focused race tests passed (1.784s); Linux vet passed. Actual Linux-root warm/collection/qualified-lane tests and another actual quarantine diagnostic remain separate pending gates. No other closure requirement was relaxed, no journal was rewritten, and no resource hold was released.
