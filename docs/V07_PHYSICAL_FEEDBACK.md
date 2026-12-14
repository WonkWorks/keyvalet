# v0.7 physical feedback

The implementation is included in published dev4, whose Green dual-image OTA
qualification passed. See [current status](STATUS.md#v07-dev4-firmware-checkpoint--december-13-2026).
This does not qualify production actuation, final power/solenoid/reed behavior
or ABS enclosure installation. The candidate-stage record follows as history.

This source-only candidate preserves M6 authorization, both structural actuation
inhibits, firmware descriptors and the partition table. It is not a new approved
installation package. Do not substitute these build outputs for accepted v0.6
artifacts. The feedback change itself includes no backend/certificate change.
The separate [RELEASE_DEVICE extension](V07_RELEASE_DEVICE.md) preserves these
feedback behaviors and adds its restricted non-actuating controller mode.

## Ring ownership and electrical assumptions

`hardware_io.c` exclusively renders GPIO4 using LEDC low-speed timer 1/channel 1,
4 kHz, 8-bit PWM. Piezo GPIO11 retains timer 0/channel 0. Both explicitly use
XTAL because ESP32-C6 shares a low-speed clock source; changing piezo frequency
does not change the ring timer. PWM configuration failure fails initialization;
it is not silently reported as successful breathing.

The existing low-priority connectivity task renders at 25 ms intervals; READY
lease/environment refresh remains at its original 250 ms cadence. No extra task,
fade service, busy loop or animation timer is added. LED priority is:

1. Active monitored door alarm, including audible-silence windows: three 100 ms
   flashes separated by 100 ms, then pause to complete an 1800 ms cycle.
2. Physical confirmation: 1800 ms quadratic breathing, duty 8..180; successful
   release gives three 100 ms on/off pulses. Expiration/cancellation cancels the
   effect; an alarm discards success pulses rather than replaying them later.
3. Connectivity: Wi-Fi plus current READY authorization is steady; Wi-Fi down
   retains the existing slow blink and initial 30-second grace. Open WSS or
   maintenance authorization alone never means READY.
4. Off. A diagnostic toggle lasts at most one second and cannot override alarm
   or confirmation. Higher-priority rendering always wins.

Confirmation callers publish only the small LED state under a short critical
section, never taking the flash/output mutex or calling LEDC. Visible changes
occur on the next 25 ms owner tick. Alarm publication is atomic; rendering
attempts do not wait for the output mutex. No driver/flash work is inside the
feedback-state critical section.

The actual M6 button gate publishes waiting/success/cancel events. Its debounced
release, not its threshold beep, confirms physical presence (5000 <= held ms <
10000). The LED also expires independently if no further USB messages arrive.
Visual success is not signature verification or TowneCore acceptance. Consuming
or canceling a ceremony never restarts breathing. Consumption lets the bounded
success pulses finish; cancellation of an armed gate terminates them. No delayed
success animation is queued.

Hardware qualification still must check the actual ring's resistor/driver,
safe current, active polarity, brightness and PWM behavior, and verify timing
under Wi-Fi/flash load. Identical buttons used elsewhere are not a bench result
for this PCB. No hardware qualification was performed for this candidate.

## Audio

The existing asynchronous sequencer remains. Priority is urgent alarm > reminder
alarm > physical hold/pairing > unlock > startup/diagnostics/reserved acceptance
melody > Wi-Fi. Preemption drops the old completion callback and sequence.
The shared esp_timer callback never waits for the piezo mutex; contention
reschedules a short attempt instead of blocking solenoid cutoff. An already
dispatched callback cannot advance a newer sequence before its deadline.

| Event | Sound |
| --- | --- |
| Startup / diagnostic chirp | Unchanged 2600/70, gap 25, 3400/90 (Hz/ms) |
| Wi-Fi acquired | 1800 Hz / 65 ms; at most one successfully started cue per boot |
| Physical threshold | Existing 1000 Hz / 120 ms, subordinate to alarms |
| Successful actuator start | 2400/45, gap 45, 2800/45 |
| Unexpected opening | Existing urgent pattern unchanged |
| Open too long | Existing reminder pattern unchanged |
| Authoritative final pairing acceptance | No trigger implemented |

The actuator-start boundary publishes an atomic cue request only after the
real pulse API succeeds. No audio mutex/peripheral call precedes energization.
The existing controller task services the request (normally within 25 ms),
overlapping the 350 ms pulse; requests older than 100 ms or blocked by higher
priority audio are dropped. Cue failure cannot fail, stretch or postpone the
pulse. M6's production normal/recovery inhibits still reject the pulse before
any request is published. The sound is not proof of coil current or door opening.

The previous 1500/80, gap 70, 2000/100, gap 60, 2100/220 melody is retained as
`keyvalet_piezo_play_pairing_accepted()` with no production caller. A future
authenticated backend acknowledgment must bind UID, installation, lifecycle
epoch and fresh operation/challenge, and deduplicate announcement durably.
Neither a button hold, local enrollment nor an unauthenticated browser event
may invoke it. That coordinated contract remains unimplemented.

The octet-beep sequence, activity, ordinary button action and last-octet-only
network helper are removed. Full IPv4 USB/browser diagnostics remain.

## Alarm acknowledgment and reboot

Each sensor independently receives 45, 30, then 15 seconds of audible suppression.
Only a short release outside an owned confirmation gesture can acknowledge.
Already-silenced alarms do not consume another allowance or extend a deadline.
A fourth acknowledgment grants no silence. A different unsilenced alarm remains
audible. Visual alarm state is independent of suppression.

The four counters reside in a versioned, CRC-protected 12-byte atomic NVS blob,
`keyvalet/alarm_ack_v1`, using the existing default partition and flash-safety
gate. Each granted acknowledgment commits and independently reads back its
counter **before** silence is granted. At most three such transactions occur
per sensor episode; one more transaction resets that sensor after five seconds
continuously confirmed closed. There are no periodic writes. Pending input
events defer closure reset. Configuration invalidates closure timing but does
not replenish counters, and disabling/unknown inputs cannot establish closure.

No silence deadline is persisted. Reboot restores counters only. A monitored
OPEN baseline now raises an urgent alarm at startup/reconfiguration; otherwise
reboot could suppress an unresolved alarm indefinitely. This intentionally
changes the old quiet OPEN baseline, without fabricating an input-edge journal
event. Closure clears the current alarm immediately, but does not replenish its
allowances until the full five-second closed interval. A rapid reopen retains
the counter; reboot/unknown sampling restarts the closure interval.

Storage failure, corruption or uncertain/readback failure rejects silence and
latches all allowances exhausted in RAM. Committed counts survive reboot;
uncommitted allowances were never granted. The fault latch is reconsidered only
on reboot with a healthy record, not healed by a button or configuration update.
No new persistence architecture or timer-driven flash writes are required.
Rollback to older firmware that ignores this new blob is not a reboot guarantee:
release integration must update/qualify both normal and recovery images.

While a ceremony is armed, button ownership covers the full gesture, even if
the ceremony is canceled before release. Release cannot also silence an alarm
or restart the device. Alarm indications retain priority; the operator may
explicitly cancel a ceremony if necessary. Outside ceremonies, long holds are
not short alarm acknowledgments; the ordinary restart gesture remains.

## Offline reproduction

Use the pinned ESP-IDF v5.5.5 environment and existing host dependencies:

```sh
python -B tests/host_dependencies.py --build
python -B tests/run_m6_checks.py
```

The USB monitor host test needs temporary PTY/local IPC access, not a board.
The feedback groups exercise the real LED model, GPIO/PWM owner, piezo sequencer,
physical gate, controller and NVS adapter, including before/after-commit cuts,
malformed/corrupt records, failed readback, reboot, priorities, hold boundaries,
per-sensor independence, closure reset, configuration and actuator rejection.
The existing normal/recovery no-actuation and signing/replay regressions remain
required. Firmware validation uses fresh build/config paths, never accepted
build/package directories. Development validation can retain existing M6
descriptors; v0.7 release identity/package integration is a separate assignment.

No hardware operation, release packaging, publication or Git checkpoint is
authorized by this document. Offline success permits review for separately
authorized release integration, not deployment or physical acceptance.

### Local validation result

- Full host regression runner: **48/48 groups passed**. The monitor group ran
  with permission for its temporary local IPC socket and PTY, not a USB device.
- ESP-IDF v5.5.5 ESP32-C6 normal and recovery builds passed in fresh temporary
  directories, using the existing M6 defaults/descriptors for development
  validation only. No release version/package was created.
- `git diff --check` passed. Partition table, pinned configuration and tracked
  release artifacts are unchanged. All eight historical P0 payload/manifest
  checksums passed.
- No hardware qualification, live credential access, backend change or commit.

## Exact change inventory

Added:

```text
docs/V07_PHYSICAL_FEEDBACK.md
main/alarm_ack.c
main/alarm_ack.h
main/led_feedback.c
main/led_feedback.h
tests/alarm_ack_store_test.c
tests/feedback_controller_test.c
tests/host_stubs/driver/ledc.h
tests/led_feedback_test.c
tests/physical_feedback_test.c
tests/piezo_feedback_test.c
```

Modified:

```text
main/CMakeLists.txt
main/admin_usb.c
main/connectivity_indicator.c
main/control_logic.c
main/control_logic.h
main/device_controller.c
main/hardware_io.c
main/hardware_io.h
main/hardware_profile.c
main/hardware_profile.h
main/network_manager.c
main/network_manager.h
main/piezo.c
main/piezo.h
tests/control_logic_test.c
tests/controller_configuration_test.c
tests/host_stubs/esp_timer.h
tests/host_stubs/freertos/FreeRTOS.h
tests/host_stubs/freertos/queue.h
tests/m6_admin_integration_test.c
tests/m6_admin_test.py
tests/m6_bootstrap_usb_integration_test.c
tests/m6_bootstrap_usb_test.py
tests/m6_channels_controller_test.c
tests/m6_channels_test.py
tests/m6_foundation_test.py
tests/m7_purpose_neutral_test.py
tests/run_m6_checks.py
tests/wifi_provision_test.c
```

Removed obsolete octet audio files (recoverable from Git HEAD):

```text
main/audio_sequence.c
main/audio_sequence.h
tests/audio_sequence_test.c
```
