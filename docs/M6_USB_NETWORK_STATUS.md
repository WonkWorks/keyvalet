# M6 automatic USB IPv4 reporting

Authoritative current M6 contract: **NETWORK-USB-V1**. Read-only network
configuration evidence, not cryptographic device authentication. No earlier
response parser, field negotiation, subnet inference, network discovery or
additional service is provided. Standard Improv, factory RPC 0x85, FRESH,
maintenance_v2 and the actuation inhibit are unchanged.

## Exact operation

Use the existing Improv Serial **0x80 current-network query**, with no request
data: RPC payload bytes `80 00`. Standard framing remains `IMPROV`, version 1,
packet type 3, payload length 2, payload, checksum, optional transport newline.
`tools/improv_serial.command(0x80)` builds it. Results use the existing type-4
length-prefixed UTF-8 string framing and transport error handling.

Every successful response contains exactly five strings:

```text
["NETWORK-USB-V1", "keyvalet-000102030405", "connected", "Example Wi-Fi", "192.168.1.42"]
```

1. Exact protocol marker `NETWORK-USB-V1`.
2. Full `keyvalet-` plus twelve lowercase hex digits, independently read from
   ESP-IDF station MAC at query time. Failure to obtain it rejects the query.
3. One state from the following table.
4. Actual current station SSID (up to 32 UTF-8 bytes), or empty as below.
5. Current complete dotted-decimal IPv4, or the **empty string**, never a guessed
   subnet, hostname, zero address, old lease or null.

| State | Meaning | SSID | IPv4 |
| --- | --- | --- | --- |
| connected | Validated current connection, live interface up and address assigned | actual | actual assigned address |
| connected_no_ipv4 | Actually associated, but no current accepted usable IPv4 | actual | empty |
| provisioning | Requested Wi-Fi setup is in progress, not yet associated | empty | empty |
| connecting | Reconnection attempt, not yet associated | empty | empty |
| disconnected | Saved configuration, no current association/attempt | empty | empty |
| unconfigured | No saved configuration or association | empty | empty |
| unavailable | Network manager unavailable | empty | empty |

Priority is unavailable, connected, connected_no_ipv4, provisioning, connecting,
disconnected, unconfigured. During reconfiguration an old AP can remain briefly
associated; its actual SSID may appear, but its prior IPv4 is immediately withheld.
The candidate SSID/password is never returned as if it were an established link.
No password or persistent configuration is exposed.

## Freshness and implementation

The existing network worker owns provisioning/persistence. Its accepted DHCP
generation is compared to an event-invalidated generation. STA_CONNECTED,
STA_DISCONNECTED, STA_STOP, IP loss, radio reconfiguration, accepted configure
requests and event-queue overflow invalidate prior address acceptance. GOT_IP
events must belong to this station interface and current generation; queued
old events cannot restore an invalidated lease.

Each status read obtains current AP association, requires the station netif up,
and reads its actual IPv4. ESP-IDF can return cached IP information while an
interface is down; such information is expressly rejected. DHCP reassignment is
reported from the current interface even before queued GOT_IP processing.
Address zero, pending candidate acceptance, loss, disconnect, failed interface
reads and stale generations produce an empty address. SSID is cleared when not
actually associated. Reads do not write NVS, change Wi-Fi, trigger callbacks,
change cached worker state, activate TLS or arm an enrollment operation.

The existing last-octet audible announcement remains unchanged and now reads the
same freshness-checked status. No new background poller or network broadcast is
introduced. A status snapshot can become outdated immediately afterward; it is
never a guarantee of subsequent reachability.

## Browser handoff

After submitting standard Wi-Fi settings, poll **only this existing USB query**
serially, at most once per second, with a bounded setup timeout (for example
60 seconds). Do not overlap reads. Query again after reconnect, reconfiguration
or an address-dependent failure. Stop polling on cancellation/USB loss, departure
from the Network stage, or verified connected/expected SSID/nonempty IPv4.

Require exactly five strings, the marker, canonical full UID matching the
independently identified connected device, a listed state, appropriate SSID and
canonical nonzero IPv4. The codec `improv_serial.network_status()` implements
strict validation with an optional independently expected full UID. Reject the
old two-string response rather than silently offering compatibility.

Automatically use IPv4 as the connection target; display it as information, not
an ordinary required text input/confirmation. Keep manual address entry only as
an explicit exceptional recovery option. If address is empty, keep waiting/show
the actual state; never retain the preceding address or synthesize a subnet.

An Improv provisioning result may have no URL before initial TLS commissioning;
that is not a reason to demand manual IPv4. Durable provisioning success and
current address availability are separate checks. Existing `kv_test` CONTROL
now queries 0x80 after success instead of extracting an IP from a URL.

An IP/SSID/USB UID is not authenticated network identity. Preserve independent
TLS certificate/hostname/SPKI verification, full hardware UID checks, protected
FRESH authorization and physical confirmation, reboot reconciliation and signed
disabled-lifecycle acceptance. Do not trust a responding LAN endpoint merely
because it answers at the reported address. No insecure probe or enrollment
bypass is authorized.

## Replacement development candidate

Release ID: `keyvalet-v0.6.0-dev-factory2`.
Output: `build-m6-factory-ipv4-candidate/package-a` and identical `package-b`.
Preserved superseded, unpublished candidate:
`build-m6-factory-candidate-final/package-a`, release `keyvalet-v0.6.0-dev-factory1`.

Proposed immutable asset base (not publication):
`https://github.com/WonkWorks/keyvalet/releases/download/keyvalet-v0.6.0-dev-factory2/`

All eleven filenames remain as specified in [factory enrollment](M6_FACTORY_ENROLLMENT.md).
Exact replacement sizes/hashes are in release.json and SHA256SUMS; qualification.json
binds the committed source and all eleven byte-identical assets. Independently pin
release.json; downloaded checksums are not a trust anchor. Metadata adds the exact
required field `network_usb_protocol: "NETWORK-USB-V1"`. Both variants must contain
exactly one 16-byte capability: ASCII `KVM6NET1`, then
`01 80 01 00 00 00 00 00`. The packager rejects absent/ambiguous capabilities.
This replaces the unpublished baseline, not a new updater or compatibility layer.

TowneCore follow-up is limited to consuming this response automatically, removing
ordinary manual IP confirmation and replacing the approved catalog/release pins.
No approved wizard redesign is needed. Publication, Green programming and remaining
physical acceptance/restore/rollback tests still require separate authorization.
