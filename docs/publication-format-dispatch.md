# Explicit publication format dispatch: phase A

Legacy exports remain envelope version 1 with no `publication_format` field.
Omission preserves their serialized bytes and command hashes. Envelope version 2
requires an exact selector `{version:2,format:"raw-zero-gzip-v2",encoder_profile:
"gzip-best-speed-go1.27.3-profile1"}`. Restore sources optionally carry that same
selector; nil means v1, never automatic format discovery. Empty/unknown tuples
and a selector on a v1 export envelope are invalid.

The selector is part of the existing command/spec hashes. Existing grants,
helper statuses, decisions and node journals bind those hashes; their outer
record versions are unchanged. Validation recognizes the immutable tuple without
checking the currently running encoder, so historical cancellation, release,
abort and replay do not become invalid following a toolchain change.

The node verifies existing exact-version manifest bytes before requesting new
source authority. Only a missing manifest permits a new publish, and v2 publishing
requires the supported encoder and runtime toolchain before Begin/read grants.
There is no fallback to raw publication or another locator. Existing exact v2
manifests can be verified without invoking the encoder. Restore checks expected
version and pinned digest before Begin, rechecks the pin in reconstruction, and
retains fresh chunk grants and independent helper full-pair sealing. Version 2
machine cold restarts retain publication origin but never re-import it.

One context-aware slot per node client serializes synchronous publication
verification/publishing and restore reconstruction, including backend open/close.
It is acquired before fresh source authority, without holding Client.mu. Terminal
publication/result cleanup, cancellation, prepared import receipts and abort paths
bypass the slot. Cancellation watchers can cancel waiters. The slot releases after
synchronous bulk work and backend close; metadata-only watchers may still be
joining. Existing drain receipts remain after those joins, and no watcher initiates
bulk I/O. This is not a process memory limit or a cross-process semaphore.

Fresh control-plane v2 admission remains hard-denied pending explicit memory
enforcement and compatible helper/worker generation admission. No public enable
boolean, default change, compressed billing, or readiness/durability claim is
introduced by recognizing and recovering versioned historical identities.
