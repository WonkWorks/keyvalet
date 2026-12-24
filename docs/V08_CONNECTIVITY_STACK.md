# v0.8.0-dev1 connectivity task stack fault — December 24, 2026

Offline investigation and correction prepared for immutable
`keyvalet-v0.8.0-dev2` publication. No device access, journal binding, firmware
installation or signing accompanies publication. Green's commissioning generation
3 and the original BIND_JOURNAL_EPOCH outcome are not changed or independently
established by this work.
The operator's untracked `diagnostics/` directory is preserved.

## Exact release and panic decode

The immutable [dev1 release](https://github.com/WonkWorks/keyvalet/releases/tag/keyvalet-v0.8.0-dev1)
tag resolves to `07b7e496c2b469284eba60131bab2e26cd30dff7`.
The downloaded `keyvalet-m6-normal.elf` is 12,273,972 bytes, SHA-256
`20d15651fb3d874d7f493019d6983cb0ee5dfea0c7f395580300f261f3353b03`.
This matches GitHub's asset digest, `source-provenance.json`, the operator's
reported firmware ELF fingerprint and the existing local diagnostic ELF.
The runtime identity is
`07b7e496c2b4-clean-production-20d15651fb3d874d7f493019d6983cb0ee5dfea0c7f395580300f261f3353b03`.

Decoded with pinned ESP-IDF v5.5.5's RISC-V toolchain:

| Address | Exact release interpretation |
| --- | --- |
| `0x40809d16` | `vPortEnterCritical`, `port.c:599`, store RA after allocating a 16-byte frame |
| `0x40809d02` (MEPC) | `xPortSetInterruptMaskFromISR`, `port.c:494`, return instruction |
| `0x40809d1c` (RA) | `vPortEnterCritical`, `port.c:605`, continuation after interrupt-mask call |
| `0x4083cda0` (SP) | RAM stack address, not code; 16 bytes below lower bound `0x4083cdb0` |

Bounds span `0x7f0` (2,032 bytes). The task allocation is 2,048 bytes;
`connectivity_le` is the truncated task name for `connectivity_led`.
The port functions are where exhausted stack protection trips, not evidence of
a defective critical-section implementation. No stack-memory dump/caller
backtrace was supplied, so the immediate caller above the port cannot be
uniquely reconstructed from these registers alone.

Reproduce the decode without opening serial:

```sh
source /home/ecash/.espressif/v5.5.5/esp-idf/export.sh
sha256sum /tmp/keyvalet-connectivity-panic-release/keyvalet-m6-normal.elf
riscv32-esp-elf-addr2line -pfiaC \
  -e /tmp/keyvalet-connectivity-panic-release/keyvalet-m6-normal.elf \
  0x40809d16 0x40809d02 0x40809d1c
```

## Root cause and binding relationship

The original source was inspected before edits. `indicator_task` runs at priority
2 with a 2,048-byte stack. Animation is 40 Hz; every 250 ms it synchronously
calls `keyvalet_readiness_service_count -> refresh`, under the READY mutex.
That is security evaluation, not merely an LED count lookup:

- `environment` samples lifecycle/settings, journal history, TLS/time and OTA
  health. OTA state/selector reads call SDK `read_otadata`, partition mmap and
  MMU/allocator locking. The original full journal/TLS snapshots remain on this
  caller's stack across those nested calls.
- `keyvalet_readiness_count -> keyvalet_readiness_refresh` serializes and hashes
  the 512-byte lifecycle record. Validation invokes P-256 key checks and SDK ECC
  locks, even with no connected READY clients. It then expires/revokes leases.
- Changes can enqueue READINESS_STATE facts. This task does not submit BIND,
  initialize a commissioning generation or select boot targets.

The original ELF prologues independently confirm 48 bytes for `indicator_task`,
368 for `keyvalet_readiness_service_count`, and 1,072 for `environment`.
Including the 64-byte refresh frame, those application frames alone retain
1,552 bytes across OTA reads, before task wrapper and SDK descendants.
Selected compiler-frame sums from the same release source/toolchain reach
1,968 bytes at an SDK mapping mutex and 1,952 at the allocation-to-ROM boundary.
Only 80/96 bytes of the nominal task allocation remain, excluding uncounted
SDK/ROM tails and interrupt/context usage. The key-validation/ECC path retains
1,616 bytes, leaving only 432. The previous startup checker covered main-task
startup paths, not this independent background task; host mocks did not expose
the real SDK nested stack cost.

Journal binding can expose this preexisting allocation defect. The OTA checks
are short-circuited until the journal is healthy and `keyvalet_history_bound`
is true, followed by confirmed local startup health. A successful durable bind
could enable the deeper path immediately and on subsequent boots. The chirp is
scheduled before main finishes local health/trial confirmation; this timing is
consistent with the report. Recovery uses the same polling path: its permanent
actuation prohibition does not make these stack frames safe.

This is not proof that Green's bind committed, or that its records are corrupt.
BIND executes in the administrative caller, refuses an already-bound history,
checks the exact produced sequence and raw-partition witness, then persists the
history record. An interrupted result/receipt can leave a durable effect. New
DEVICE_BOOT events prove neither a failed bind nor a safe retry. Keep the
original outcome **unknown** until fresh authenticated read-only reconciliation.

## Minimal correction

Only `main/readiness_service.c` production code changes:

- Full journal/TLS temporary status snapshots use static service scratch.
- The polling wrapper's environment uses private static scratch.
- All accesses remain inside the existing READY mutex. Every sample is freshly
  populated; no READY, journal, lifecycle or OTA authorization is cached.

This adds 1,384 bytes of fixed scratch RAM (344 environment, 168 journal, 872
TLS status), without heap allocation or another task. It removes 1,392 bytes of
nested compiler frames on the OTA path. No stack allocation, persistence codec,
protocol, gate ordering, image capability, GPIO, partition or startup policy is
changed. Larger request handlers retain invocation-owned environments.

| Compiler evidence, both roles | Original | Corrected |
| --- | ---: | ---: |
| `environment` | 1,072 | 32 |
| polling wrapper | 368 | 16 |
| selected OTA mapping/mutex sum | 1,968 | 576 |
| selected allocation-to-ROM sum | 1,952 | 560 |
| selected lifecycle/ECC mutex sum | 1,616 | 1,264 |

Minimum headroom among the corrected checked paths is 784 bytes of the nominal
2,048-byte allocation. The regression requires at least 512 bytes reserve and
rejects restored large scratch frames or solving it by increasing the task.
These are selected compiler-frame sums, not a complete call-graph bound or
runtime high-water claim. ROM allocation, error logging and interrupt tails
still require bench measurements.

## Offline qualification

Normal and Recovery builds from the corrected working source passed with the
pinned SDK and unchanged production defaults, using isolated build/config paths
and `-DCMAKE_C_FLAGS=-fstack-usage`. These are dirty-tree test images, not release
or installation artifacts.

- `tests/connectivity_stack_test.py`: five checker self-tests; corrected Normal
  and Recovery pass; retained original-release compiler evidence rejects.
- `tests/readiness_test.py`: 338 assertions, real JSON/P-256/service code; 128
  concurrent polls per role with no writes; bound/unbound history, local-health,
  selector and OTA VALID/PENDING gating; lost gates revoke rather than restore
  prior READY. Additional concurrent polling, authorization queries, health-gate
  changes and network revocation do not resurrect a lease. Only platform
  storage/OTA calls are mocked.
- `tests/m6_admin_test.py` under ASan/UBSan (leak detection disabled): operational
  authorization, actual journal binding adapters, fail-closed lifecycle/replay,
  permanent Recovery denial and 165-process dual-image/power-cut matrix pass.
- Factory USB: 50 scenarios per role; historical V2/new V3 canonical vectors,
  allocation ownership and both existing startup-stack checks pass. Six
  startup-checker self-tests pass. Whitespace and Python syntax checks pass.

Builds: `/tmp/keyvalet-connectivity-fix-normal` and
`/tmp/keyvalet-connectivity-fix-recovery`. Compiler tests:

```sh
python tests/connectivity_stack_test.py --self-test
python tests/connectivity_stack_test.py --build /tmp/keyvalet-connectivity-fix-normal
python tests/connectivity_stack_test.py --build /tmp/keyvalet-connectivity-fix-recovery
```

## Original state-preserving proposal — superseded preference

The initial investigation required both slots and generation 3 to be preserved.
The operator subsequently clarified that generation preservation is a preference,
not a requirement, and prefers established retirement/factory installation over
new in-place recovery capabilities. The following is the original conservative
proposal, not the selected procedure. See the current
[Green recovery decision and operator gates](V08_GREEN_RECOVERY.md).

1. Stop automatic administrative retries in the operator workflow. Do not repeat
   BIND, recommission, erase/reset storage, acknowledge away journal history or
   assume Recovery is immune. Preserve generation 3, UID/authority, certificates,
   Wi-Fi, replay history, journal and both current firmware slots. Keep the
   commissioning/control outcome unknown in TowneCore; no cloud changes here.
2. Review/commit and clean-package a correction only under separate release
   authorization. Qualify on spare hardware first with actuation disabled and
   real SDK OTA/NVS paths, bound and unbound journals, repeated boots, Wi-Fi/TLS
   transitions, READY expiry/revocation and administrative concurrency. Observe
   the connectivity task via a task-aware debugger/high-water measurement;
   require at least 512 bytes measured minimum headroom across the exercised
   cases and no panic, false READY, storage mutation from polling or actuation.
   Existing USB/HTTPS stack metrics do not measure this task.
3. Obtain separate approval for any Green access or repair operation. ROM access
   could hold execution without running either affected application, but does
   not itself repair it. Do not infer that already-VALID firmware will be
   automatically rolled back for this later panic. No reset/selection/write
   command is prescribed here. Installing corrected firmware would necessarily
   change a slot, so it requires a new explicit exception to the present
   both-slots-preserved boundary and a reviewed bounded state-preserving plan;
   no erase-all/factory-recommissioning procedure is appropriate.
4. Once a separately authorized repair yields stable execution, collect fresh
   authenticated read-only ADMIN/journal evidence: UID, generation 3, authority,
   installation/lifecycle, enablement, journal epoch/binding/ACK/produced cursor,
   storage health and the original operation ID/outcome/receipt if retained.
   Reconcile with the original signed payload/witness. Preserve all new boot
   events. If evidence cannot establish the outcome, stop; do not replay the
   original request or declare it failed.

The correction's release record is provided by the immutable dev2 tag, public
source provenance, qualification and pair/checksum assets. Dirty-tree hashes
above are not installation pins. Dev1 remains immutable and unchanged. No
device operation is authorized by a published asset or by this report.
