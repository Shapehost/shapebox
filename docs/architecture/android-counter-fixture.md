# Offline Android RAM and durable counter fixture

This source-owned APK supplies the app-state probe for the pending managed Android two-cycle and 100-cycle gates. It is a debuggable laboratory fixture, not a Play release. It declares no permissions, backup, service, provider or receiver. Its one exported launcher accepts a 32-character lowercase hexadecimal `run_id`. Root alone installs it inside the isolated Android lab after candidate readiness; no device installation occurred during authoring.

A process-static engine owns the random canary, run ID, PID, `/proc/self/stat` start ticks and guest boot ID. RAM starts at zero and never loads a counter or canary from disk. A single worker advances every 250 ms, writes one compact receipt to an exclusive temporary file, fsyncs it, renames it over `state.json`, fsyncs the parent, then acknowledges the durable sequence in RAM. Failed writes fence the worker. At most one write is outstanding. The fixed 200,000-step limit bounds the run to approximately 13.9 hours at the requested interval; delays can extend wall time. State and temporary receipts are each at most 1,024 bytes, with a 32-byte started marker and constant filenames. No app log grows with sequence.

The process atomically claims `files/counter` using exclusive directory creation. A new process refuses any existing run directory without reading or modifying its data. Activity recreation reuses the same process engine; a different run intent refuses. This deliberately makes a crash/relaunch fail acceptance instead of reconstructing RAM from persisted state. Resetting app data is a separate new-run action and must never be a restore fallback. The visible Activity keeps the screen awake without requesting a permission.

## Independent observations

The Activity's `dump` emits `AC_RAM_V1` followed by a bounded JSON object read directly from the engine. `files/counter/state.json` is the separately synced disk receipt. A disk receipt alone is not RAM proof.

After an explicitly authorized lab installation, the intended launch is:

```sh
adb shell am start -W -n com.agentscloud.counter/.MainActivity --es run_id <32-lowercase-hex-run-id>
```

The managed collector must bracket a bounded `run-as com.agentscloud.counter cat files/counter/state.json` read with two bounded `dumpsys activity top` reads containing exactly one current `AC_RAM_V1` marker. It must independently collect actual PID/start ticks and typed guest boot identity. `android_counter_contract.observe` validates the bracket and identity; `warm_progress` requires the same boot, PID, ticks, canary and run, with increasing RAM and durable sequences after resume. A pending write may leave RAM exactly one step ahead of its acknowledged durable sequence.

Actual ReDroid acceptance must establish that the app can read `/proc/sys/kernel/random/boot_id` and `/proc/self/stat`, that Activity dumps reach the caller, and that app-private directory fsync/run-as work. JVM tests and APK signature verification do not establish those Android behaviors. No managed controller wiring, cold app acceptance or RAM restore acceptance is claimed here.

## Offline build and validation

The builder uses installed SDK platform/build-tools 34 and JDK 17 without dependency downloads. It hashes source, builder, SDK jars, JDK modules and tools before and after building. It runs portable JVM commit-fence, cap and separate-process restart-refusal tests; assembles/signs/verifies the APK; checks package and permission declarations. Each tool has a 90-second limit and bounded output. An ephemeral private test signing key exists only in the build's temporary directory and is deleted. Each invocation has a new signing certificate, so APK bytes are not claimed reproducible across builds. Preserve the exact APK/receipt pair.

```sh
python3 scripts/lab/build_android_counter_apk.py \
  --sdk /Users/cristian/Library/Android/sdk \
  --jdk /Users/cristian/.local/share/mise/installs/java/temurin-17.0.19+10 \
  --output <new-private-output-directory>
python3 -m unittest discover -s scripts/lab -p test_android_counter_contract.py -v
```

The recorded offline build passed JVM tests, v2/v3 signing and permission checks: APK 12,689 bytes, SHA256 `305ef6ea756356b10470cb991a9c97838a854949028ad03a55052b86d24c97c8`. The receipt binds the exact Java and builder hashes; Python observation validation separately passed all three tests. Earlier development builds encountered unavailable public `O_DIRECTORY` and Android bootclasspath lambda support; both were corrected before this build. No Android runtime was used.

[Build and candidate receipts](../reports/evidence/android-counter-fixture/index.json) retain distinct evidence. The new immutable candidate `/var/lib/agents-cloud/android-images/candidate-ZPpoAmkl` has all eleven manifest files independently verified, including the exact static BusyBox extracted read-only from ext4. Its manifest SHA256 is `4c26789b0bfd9229283778183a7c6bbf9028d99c0b2007c517dc8e1f1dca9447`; root and data remain 4 GiB and 8 GiB. The earlier candidate is preserved. This is build verification only: first boot, Docker/import, Android readiness and checkpoints remain unqualified. The active frozen Linux acceptance run and network bundle were not changed.

## Product-runtime collector and warm strategy

`android_persistent_acceptance.counter_observation(runtime, binding, run_id)` now provides the real product-runtime adapter. It validates exact typed Android readiness before and after collection. All app commands go through the existing bounded guest executor and fixed loopback ADB target. The collector reads an independent single PID, `/proc/PID/stat` start ticks and boot ID on both sides of the RAM/disk bracket. PID changes, multiple PIDs, foreign Activity headings, duplicate/missing markers, truncated commands and different guest boot identities fail closed. Activity dumps use the package selector (`dumpsys activity com.agentscloud.counter`) to reduce unrelated output; actual Android output compatibility remains a lab gate. No command launches an app, clears data, installs an APK or creates a container.

A managed harness can construct `WarmCounter(lambda: counter_observation(runtime, binding, run_id))`, call `before_suspend()` before its authorized managed Suspend, then `after_resume()` after Resume and readiness. The strategy accepts only ordered cycles with strict app progress, retains its pending observation on failure, and counts a cycle only after validated continuity. The caller must allow actual app progress before sampling; the strategy does not retry a failed restore or restart the app. This adapter is connected to the product-owned runtime, but the full managed Android driver still depends on the pending retention integration and explicit Android resource admission. It is not a substitute for actual two/100-cycle execution.

Focused collector tests cover fixed command ordering, independently changed process identity, duplicate/foreign markers, truncation, warm-cycle order/progress and typed readiness on both sides. Eight collector/contract tests pass locally; no Android process was launched by these tests.
