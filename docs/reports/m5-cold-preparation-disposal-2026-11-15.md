# Abandoned cold preparation disposal — validation in progress

This increment follows the cold-recovery acceptance merged in PR #116. It adds explicit disposal of a cold attempt that has not launched, retaining the source checkpoint and logical machine charge until separate typed source cleanup. The full implementation goal and M5 remain in progress.

## Contract and review

Disposal binds an exact cold command and uses a dedicated short-lived grant. The helper writes a durable fence under the same ownership locks as cold preparation, verifies absence of launch/session/resource evidence, and removes only files and directories pinned by protected allocation records. An incomplete allocation without an inode receipt remains held; a launch marker remains uncertain even if no live process is visible.

A completed cold runtime wins the race. Review identified a publication gap when its target completion was durable but its source completion was missing. The helper now repairs only that exact source publication under disposal authority, without launching, fencing or removing the completed owner; the worker subsequently reports the completed result normally.

The control plane separately tracks target disk release, retaining the logical machine row and old-source debt. Typed source collection after disposal names the actual old source; it never fabricates a stopped cold runtime.

## Current validation

- Shared contract/grant native race checks and vet passed.
- Actual PostgreSQL tests passed for disposal/winner races, exact replay, unrelated reservation preservation, logical machine quota, target-only compute/disk release, final source cleanup, inventory, HTTP authorization/Origin/CSRF, and migration preservation.
- Focused native worker/client/HTTP race checks and 40 dashboard tests passed. Root-only Linux filesystem and installed disposal evidence are still pending.
- Four disposal fixture tests, seven existing refusal/cold tests and Python compilation passed.
- Fresh strict SSH verification reached the expected isolated VM UUID. Guest preflight at `2026-11-15T04:17:56.055772Z` found previous fixture resources absent, forwarding disabled, no network namespaces, local object storage active and the old quarantine preserved.

## Lab-only fault preflight

A temporary bounded unit verified a distinct mount namespace. The first preflight stopped before mounting because `PrivateMounts=yes` alone left a shared covering mount. Its failure log is retained. The corrected preflight made only the exact covering mount private inside a namespace held by a file descriptor, verified non-shared propagation, and bound an owned test file. The helper view changed while the host view remained unchanged. An `openat2` check using the product's resolution flags returned `EXDEV`; exact unmount restored the original view. The owned unit and test directory were removed.

The installed fixture will inject this mount-boundary fault only after an exact source claim is observed and before launch. It must observe an authenticated complete root clone, absent data clone/launch evidence, and a joined incomplete helper call before removing the fault and requesting disposal. Inotify close-write observation is not by itself a power-loss durability claim. No product fault hook or filesystem guard relaxation is used.

Installed acceptance, final evidence inventory, exact integrated review and PR publication remain pending.
