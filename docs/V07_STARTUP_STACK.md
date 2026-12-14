# v0.7 startup-stack correction (released dev3; retained in dev4)

The correction was committed at
`841d28c4d68094b23336368bc943a4b6e8718a5a` and published as dev3. Dev4 source
`8099e6264d2c6f97feaa2447a4dd12a08803c4a4` retains the same source tree.
Clean Normal/Recovery release builds and compiled-stack regression checks passed
for both releases. Green subsequently booted both dev4 variants healthy/SDK
VALID during the December 13, 2026 [dual-image OTA qualification](V07_DUAL_IMAGE_OTA.md#green-physical-qualification--december-13-2026).
Physical runtime stack high-water margin was not independently measured.

The approved dev2 Normal ELF reserves 1,280 bytes in `app_main()` and 3,952
bytes in `keyvalet_release_init()`. Their simultaneous 5,232 bytes exceed the
effective 4,096-byte main-task stack before wrapper/callee costs. The release
frame is reserved before the absent-namespace return. This is a confirmed
firmware defect, not a proven explanation of Green's historical failure.

## Bounded correction

Release initialization allocates one 3,072-byte, invocation-owned union only
after opening an existing release namespace. Two redundant record buffers are
used until validation and selection copy the chosen record to existing durable
RAM state. That scratch lifetime then ends; the union can hold lifecycle decode
outputs or the adoption trust read. No scratch storage is shared across tasks.
Every allocated exit securely zeroizes and frees the workspace. Allocation
failure closes the NVS handle and retains blocked/restricted quarantine.
An absent namespace requires no workspace. No validation, persistence, release
transition, OTA selector, protocol, partition or stack-configuration change is
part of this correction.

The same review found a second conditional startup overflow: adoption
finalization nested its 864-byte frame with `advance` (1,552), `save` (32) and
`write_record` (1,584), plus the 1,312-byte caller/wrapper: 5,344 bytes before
SDK callees. Those invocation-owned lifecycle/TLS, next-record and readback
buffers are now checked heap allocations too. Mirror ordering, independent
readback and fail-closed quarantine are unchanged. Allocation-cut tests cover
all six allocations in successful finalization, including reboot reconciliation
when an earlier mirror became durable before a later allocation failed.

## Offline reproduction

Use the pinned ESP-IDF v5.5.5 checkout and existing host mbedTLS dependencies.
Choose fresh build/config paths; never reuse an accepted release directory.
For example, from the repository root after sourcing IDF's `export.sh`:

```sh
idf.py -B /tmp/keyvalet-v07-dev3-stack-normal \
  -DSDKCONFIG=/tmp/keyvalet-v07-dev3-stack-normal.sdkconfig \
  '-DSDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.m6.defaults' \
  -DPROJECT_VER=0.6.0-m6-normal -DCMAKE_C_FLAGS=-fstack-usage build
idf.py -B /tmp/keyvalet-v07-dev3-stack-recovery \
  -DSDKCONFIG=/tmp/keyvalet-v07-dev3-stack-recovery.sdkconfig \
  '-DSDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.m6.defaults;sdkconfig.m6-recovery.defaults' \
  -DPROJECT_VER=0.6.0-m6-recovery -DCMAKE_C_FLAGS=-fstack-usage build
python tests/startup_stack_test.py --self-test
python tests/startup_stack_test.py --build /tmp/keyvalet-v07-dev3-stack-normal
python tests/startup_stack_test.py --build /tmp/keyvalet-v07-dev3-stack-recovery
python tests/release_device_test.py
python tests/m6_admin_test.py
python tests/event_contract_test.py
python tests/stack_allocation_contract_test.py
```

The event runner includes ADMIN/dual-image, TLS, feedback, journal, readiness
and no-actuation/bootstrap fixtures. ADMIN includes the accepted Factory2-style
unbound-journal/unapproved-channel flow through signed stage/activation and
separate-process Normal/Recovery trials. Its dedicated startup case constructs
health from real persistent adapters rather than the fixture's all-healthy
helper; RF/TLS availability and RTOS/SDK peripherals remain host models. The
actual early release gate is tested separately by the release fixture.
These do not execute a physical device or the full RTOS `app_main()`.

Existing sanitizer switches are `KEYVALET_RELEASE_SANITIZE=1` and
`KEYVALET_ADMIN_SANITIZE=1`. ASan/UBSan validation uses
`ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1`; this is not a
LeakSanitizer result. The release fixture separately asserts secure erasure,
no outstanding workspace, and balanced initialization NVS handles on exit,
including allocation failure with an existing valid release transaction.

## Compiler evidence and limitations

Both local variants produce these GCC `-fstack-usage` frame sizes:

| Function | Bytes |
|---|---:|
| IDF `main_task` | 32 |
| `app_main` | 1,280 |
| `keyvalet_release_init` | 48 |
| `keyvalet_release_finish_adoption` | 16 |
| `advance` | 32 |
| `write_record` | 48 |

The simultaneous application frames are now 1,328 bytes; including the IDF
wrapper gives 1,360. The main allocation is unchanged: configured 3,584 plus
IDF's non-nano-format 512 bytes. Selected nested frame sums are checked against
this budget with at least 512 bytes of uncounted headroom. The regression
rejects missing/dynamic evidence, an enlarged stack budget, the old dev2 frame,
and excessive nested growth. Function names are qualified by translation unit.

The largest selected sum is 3,152 bytes along retained-image hashing through
`esp_flash_read`, leaving 944 bytes **before uncounted deeper calls**. Other
checks cover record/lifecycle validation, clean-image verification, ordinary
security restore, maintenance-pair restoration and adoption finalization. They are conservative frame
sums, not complete SDK call-graph bounds. ROM/assembly, virtual/indirect calls,
interrupts and deeper SDK/crypto/NVS calls prevent a complete static bound here.
These static checks do not measure runtime stack high-water margin. Subsequent
Green startup acceptance is recorded above, separately from this offline evidence.

## Historical candidate release boundary

The original candidate results were dirty-tree qualification builds with existing M6 role descriptors,
not an approved dev3 package. A separately authorized clean checkpoint requires
new binary/ELF hashes, full runtime build identities, manifests, provenance and
explicit dev3 approval. Never redirect dev2 approval or replace its immutable
assets. Physical startup/trial/rollback and stack-margin qualification remain
required before deployment. No commit, publication or device operation is
authorized by this document. That candidate boundary is preserved as history;
the current immutable release and later physical result are linked above.
