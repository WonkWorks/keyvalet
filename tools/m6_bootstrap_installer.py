#!/usr/bin/env python3
"""Guarded M5 -> M6 ROM bootstrap. Never writes data partitions or OTA metadata.

The first recovery image replaces the currently selected M5 slot. The other M5
slot remains a manual ROM fallback until the recovery application has booted.
Normal selection and lifecycle adoption are performed by the separately signed,
physically confirmed BOOTSTRAP-USB-V1 firmware protocol, never by this ROM tool.
"""
from __future__ import annotations

import argparse
import binascii
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import time
import io

from package_firmware import APP_OFFSETS, FLASH_BYTES, PARTITIONS, PARTITION_SHA256, SLOT_BYTES, checked_image
from maintenance_manifest import capability, manifest as ota_manifest
from package_bootstrap import bootstrap_capability
from bootstrap_provenance import validate as validate_provenance

BOOT_END = 0x8000
TABLE_OFFSET = 0x8000
TABLE_BYTES = 0xC00
OTA_OFFSET = 0xD000
OTA_BYTES = 0x2000
SECTOR = 0x1000
FILES = ("bootloader-m6-rollback.bin", "keyvalet-m6-normal.bin",
         "keyvalet-m6-recovery.bin", "partition-table.bin",
         "normal.ota.manifest", "recovery.ota.manifest", "source-provenance.json")
PRESERVED = tuple((offset, offset + length, name) for name, _, _, offset, length in PARTITIONS
                  if name not in ("ota_0", "ota_1"))


class InstallError(ValueError):
    """A failed preflight or an uncertain write; never advance automatically."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise InstallError(message)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"Duplicate manifest key: {key}")
        result[key] = value
    return result


def rounded(length: int) -> int:
    return (length + SECTOR - 1) // SECTOR * SECTOR


def write_range(offset: int, length: int, kind: str) -> tuple[int, int]:
    """The only ROM write targets; check the entire sector erase extent."""
    require(isinstance(offset, int) and isinstance(length, int) and length > 0,
            "Invalid write extent")
    end = offset + rounded(length)
    allowed = ((0, BOOT_END),) if kind == "bootloader" else (
        tuple((start, start + SLOT_BYTES) for start in APP_OFFSETS)
        if kind in ("recovery", "normal") else ())
    require(any(offset == start and end <= stop for start, stop in allowed),
            f"Forbidden {kind} flash range {offset:#x}..{end:#x}")
    for start, stop, name in PRESERVED:
        require(end <= start or offset >= stop, f"Write overlaps preserved {name}")
    require(end <= FLASH_BYTES, "Write exceeds physical flash")
    return offset, end


@dataclass(frozen=True)
class Package:
    root: Path
    manifest: dict
    content: dict[str, bytes]
    manifest_bytes: bytes = b""

    @property
    def sha256(self):
        return digest(self.manifest_bytes)

    def image(self, variant: str) -> bytes:
        return self.content[f"keyvalet-m6-{variant}.bin"]


def _image(path: Path, version: str, recovery: bool) -> None:
    image = checked_image(path)
    require(image.chip_id == 13 and image.segments, "Wrong target image")
    desc = image.segments[0].data
    require(desc[16:48].split(b"\0", 1)[0] == version.encode() and
            desc[48:80].split(b"\0", 1)[0] == b"keyvalet" and
            desc[112:144].split(b"\0", 1)[0] == b"v5.5.5",
            f"Wrong application descriptor: {path.name}")
    if recovery or "normal" in version:
        require(path.read_bytes().count(capability(recovery)) == 1,
                f"Wrong maintenance capability: {path.name}")
    require(path.read_bytes().count(bootstrap_capability(recovery)) == 1,
            f"Missing protected bootstrap USB capability: {path.name}")


def load_package(root: Path) -> Package:
    root = root.resolve(strict=True)
    manifest_path = root / "bootstrap.json"
    require(manifest_path.is_file() and not manifest_path.is_symlink(), "Missing bootstrap manifest")
    manifest_bytes=manifest_path.read_bytes()
    try:
        m = json.loads(manifest_bytes, object_pairs_hook=unique_object)
    except (ValueError, UnicodeError) as exc:
        raise InstallError("Malformed bootstrap manifest") from exc
    require(isinstance(m, dict) and m.get("schema") == "keyvalet-commissioned-bootstrap-v2" and
            m.get("firmware") == "0.6.0-m6" and m.get("hardware") == "keyvalet-v0.4.2" and
            m.get("chip") == "esp32c6" and m.get("esp_idf") == "v5.5.5" and
            m.get("flash_bytes") == FLASH_BYTES and m.get("flash_mode") == "dio" and
            m.get("flash_frequency_mhz") == 80 and m.get("bootloader_rollback") is True and
            m.get("installation_authorized") is False and m.get("migration_automatic") is False and
            m.get("operational_enabled") is False and m.get("maintenance_state_format") == 2 and
            m.get("bootstrap_usb_protocol") ==
            "KEYVALET-BOOTSTRAP-V1;M5-authority;physical-release;select-adopt-only",
            "Unexpected bootstrap identity, security mode or authorization state")
    require(m.get("offsets") == {"bootloader": 0, "partition_table": TABLE_OFFSET,
                                  "application_slots": list(APP_OFFSETS)}, "Manifest offsets differ")
    expected_partitions = [dict(name=n, type=t, subtype=s, offset=o, bytes=b)
                           for n, t, s, o, b in PARTITIONS]
    require(m.get("partitions") == expected_partitions, "Manifest partition map differs")
    require(set(m.get("files", {})) == set(FILES), "Unexpected package file set")
    content = {}
    for name in FILES:
        path = root / name
        require(path.is_file() and not path.is_symlink() and path.resolve().parent == root,
                f"Missing or linked artifact: {name}")
        blob = path.read_bytes()
        info = m["files"][name]
        require(type(info) is dict and type(info.get("bytes")) is int and
                info["bytes"] == len(blob) and info.get("sha256") == digest(blob),
                f"Artifact hash/length differs: {name}")
        content[name] = blob
    require(len(content["partition-table.bin"]) == TABLE_BYTES and
            digest(content["partition-table.bin"]) == PARTITION_SHA256,
            "Noncanonical partition table")
    provenance=json.loads(content['source-provenance.json'],object_pairs_hook=unique_object)
    validate_provenance(provenance,m['files'])
    for variant in ("normal", "recovery"):
        name = f"keyvalet-m6-{variant}.bin"
        require(len(content[name]) <= SLOT_BYTES, "Application exceeds OTA slot")
        _image(root / name, f"0.6.0-m6-{variant}", variant == "recovery")
        require(content[name].count(provenance[variant]['embedded_identity'].encode())==1 and
                checked_image(root/name).segments[0].data[144:176].hex()==provenance[variant]['elf_sha256'],
                'Application source/ELF identity differs from provenance')
        require(content[f"{variant}.ota.manifest"] == ota_manifest(
            content[name], variant == "recovery", m["maintenance_release_id"], PARTITION_SHA256),
            f"OTA manifest differs: {variant}")
        write_range(APP_OFFSETS[0], len(content[name]), variant)
        write_range(APP_OFFSETS[1], len(content[name]), variant)
    boot = content["bootloader-m6-rollback.bin"]
    require(0 < len(boot) and rounded(len(boot)) <= BOOT_END, "Bootloader overlaps partition table")
    checked_image(root / "bootloader-m6-rollback.bin")
    write_range(0, len(boot), "bootloader")
    print(f"PACKAGE OK: {m['firmware']} {m['hardware']} {m['maintenance_release_id']}")
    for name in FILES:
        print(f"  {name}: {len(content[name])} bytes sha256={digest(content[name])}")
    print("PACKAGE POLICY: manifest does not authorize installation; physical/operator approval is separate")
    require(manifest_path.read_bytes()==manifest_bytes,'Manifest changed during verification')
    return Package(root, m, content, manifest_bytes)


def selected_slot(otadata: bytes) -> int:
    """Decode only the unambiguous two-slot SDK OTA selection, never repair it."""
    require(len(otadata) == OTA_BYTES, "Incomplete OTA selection read")
    require(otadata != b"\xff" * OTA_BYTES,
            "Erased OTA metadata cannot establish recovery VALID without forbidden host otadata write")
    entries = []
    for sector in (0, SECTOR):
        seq, = struct.unpack_from("<I", otadata, sector)
        state, crc = struct.unpack_from("<II", otadata, sector + 24)
        if otadata[sector:sector+32] == b"\xff" * 32:
            continue
        require(seq not in (0, 0xFFFFFFFF) and crc == binascii.crc32(
                struct.pack("<I", seq), 0xFFFFFFFF), "Corrupt/incomplete OTA metadata; no repair is authorized")
        require(state not in (0, 1), "Existing NEW/PENDING_VERIFY trial; stop before any ROM write")
        if state not in (3, 4):
            require(seq <= 0x7ffffffe, "OTA sequence wrap requires separate review")
            require(state in (2, 0xFFFFFFFF), "Unsupported OTA state")
            entries.append((seq, (seq - 1) % 2))
    require(entries and (len(entries) == 1 or entries[0][0] != entries[1][0]),
            "Unknown or ambiguous OTA selection; stop")
    return max(entries)[1]


def preflight(package: Package, device, expected_uid: str, old_boot: bytes,
              old_app: bytes, phase: str = "recovery", active_slot: int | None = None,
              health: dict | None = None, repair: bool = False) -> dict:
    """Read only public firmware/selector data and on-chip hashes of protected data."""
    require(re.fullmatch(r"keyvalet-[0-9a-f]{12}", expected_uid) is not None,
            "Expected full UID required")
    require(device.chip == "ESP32-C6" and device.flash_bytes == FLASH_BYTES and
            not device.secure_boot and not device.flash_encrypted,
            "Incompatible chip, flash or security mode")
    require(device.uid == expected_uid, "eFuse MAC/full UID differs from accepted inventory")
    require(device.read(TABLE_OFFSET, TABLE_BYTES) == package.content["partition-table.bin"],
            "Physical partition table differs")
    otadata = device.read(OTA_OFFSET, OTA_BYTES)
    slot = selected_slot(otadata)
    selected_state = max((struct.unpack_from('<I',otadata,s)[0],
                          struct.unpack_from('<I',otadata,s+24)[0])
                         for s in (0,SECTOR)
                         if otadata[s:s+32] != b'\xff'*32 and
                         struct.unpack_from('<I',otadata,s+24)[0] not in (3,4))[1]
    require(active_slot is None or slot == active_slot, "OTA selection moved unexpectedly")
    require(phase in ("recovery", "bootloader", "normal"), "Unknown phase")
    require(0 < len(old_boot) and rounded(len(old_boot)) <= BOOT_END and
            0 < len(old_app) <= SLOT_BYTES, "Original artifacts exceed their regions")
    current_boot = old_boot if phase != "normal" else package.content["bootloader-m6-rollback.bin"]
    current_active = old_app if phase == "recovery" else package.image("recovery")
    if not (repair and phase == "bootloader"):
        require(device.read(0, len(current_boot)) == current_boot,
                "Current bootloader differs from approved artifact")
    if not (repair and phase == "recovery"):
        require(device.read(APP_OFFSETS[slot], len(current_active)) == current_active,
                "Selected application differs from approved artifact")
    other = device.read(APP_OFFSETS[1-slot], max(len(old_app),len(package.image('normal'))))
    require(other[:len(old_app)] == old_app or
            (repair and phase == "bootloader" and other[:len(package.image('normal'))] == package.image('normal')) or
            (repair and phase == "normal"),
            "Unaffected fallback application differs from approved artifacts")
    if phase == "normal" or (phase == "bootloader" and not repair):
        require(health is not None and health.get('uid') == expected_uid and
                health.get('package_sha256') == package.sha256 and
                health.get('image_sha256') == digest(package.image('recovery')) and
                health.get('offset') == APP_OFFSETS[slot] and health.get('state') == 2 and
                health.get('flags') == 15 and health.get('trust') == 2 and
                0 <= time.monotonic()-health.get('observed',0) <= 120 and
                re.fullmatch(r'[0-9a-f]{32}',health.get('boot','')) is not None,
                "Fresh direct USB recovery health is required; operator assertions/files are not evidence")
        require(selected_state == 2, "Recovery OTA state changed since USB observation")
    if repair and phase == 'bootloader':
        require(selected_state == 2,"Damaged-loader repair requires intact recovery with VALID OTA state")
    protected = {name: device.md5(offset, length) for name, _, _, offset, length in PARTITIONS
                 if name in ("nvs", "otadata", "phy_init", "journal", "replay_nvs", "tls_nvs")}
    require(all(re.fullmatch(r"[0-9a-f]{32}", value) for value in protected.values()),
            "Protected-region on-chip digest unavailable")
    return {"uid": expected_uid, "active_slot": slot, "recovery_offset": APP_OFFSETS[slot],
            "normal_offset": APP_OFFSETS[1-slot], "original_boot_sha256": digest(old_boot),
            "otadata_sha256":digest(otadata),"repair_context":repair,
            "original_boot_bytes":len(old_boot),"original_app_bytes":len(old_app),
            "original_app_sha256": digest(old_app), "protected_md5": protected,
            "recovery_health": health,
            "recovery_boot_verified": health is not None,
            "bootloader_readback_verified": phase == "normal"}


def verify_write(device, offset: int, artifact: bytes, kind: str) -> None:
    write_range(offset, len(artifact), kind)
    actual = device.read(offset, len(artifact))
    require(digest(actual) == digest(artifact),
            f"READBACK MISMATCH at {offset:#x}; STOP; enter manual ROM recovery")
    print(f"READBACK OK {kind} {offset:#x} bytes={len(artifact)} sha256={digest(actual)}")


def write_step(package: Package, device, report: dict, step: str,
               approval: str, expected_protected: dict[str, str], *, loader_repair=False) -> None:
    """One guarded ROM write per invocation; interruption never advances a phase."""
    require(package.manifest_bytes == (package.root / "bootstrap.json").read_bytes() and
            approval == package.sha256,
            "Explicit exact bootstrap.json SHA-256 approval required")
    require(expected_protected == report["protected_md5"],
            "Protected-region baseline changed")
    require(digest(device.read(OTA_OFFSET,OTA_BYTES)) == report['otadata_sha256'],
            'OTA metadata changed after preflight; no write')
    for name, expected in expected_protected.items():
        part = next(p for p in PARTITIONS if p[0] == name)
        require(device.md5(part[3], part[4]) == expected,
                f"Protected {name} changed before write; STOP")
    if step == "recovery":
        offset, kind, blob = report["recovery_offset"], step, package.image(step)
    elif step == "bootloader":
        offset, kind, blob = 0, step, package.content["bootloader-m6-rollback.bin"]
        require(report.get("recovery_boot_verified") is True or
                (loader_repair and report.get('repair_context') is True),
                "Recovery boot/VALID health must be independently confirmed first")
    elif step == "normal":
        offset, kind, blob = report["normal_offset"], step, package.image(step)
        require(report.get("recovery_boot_verified") is True and
                report.get("bootloader_readback_verified") is True,
                "Recovery and rollback bootloader must be verified first")
    else:
        raise InstallError("Unknown installation step")
    write_range(offset, len(blob), kind)
    if report.get('recovery_health') is not None:
        require(0 <= time.monotonic()-report['recovery_health']['observed'] <= 120,
                'Recovery health expired during ROM preflight; no write')
    require((package.root / ("bootloader-m6-rollback.bin" if step == "bootloader"
                            else f"keyvalet-m6-{step}.bin")).read_bytes() == blob,
            "Artifact changed since package validation")
    device.write(offset, package.root / ("bootloader-m6-rollback.bin" if step == "bootloader"
                                         else f"keyvalet-m6-{step}.bin"))
    verify_write(device, offset, blob, kind)
    for name, expected in expected_protected.items():
        part = next(p for p in PARTITIONS if p[0] == name)
        require(device.md5(part[3], part[4]) == expected,
                f"Protected {name} changed; STOP; manual ROM recovery")
    print("PROTECTED REGIONS OK: on-chip digests unchanged; no credential bytes exported")
    print("STOP: complete the documented boot/authorization gate before another step")


def repair_inspect(package, device, report, step):
    """Public code only; hash the full allowlisted region, never export payloads."""
    offset = 0 if step == 'bootloader' else report[f'{step}_offset']
    length = BOOT_END if step == 'bootloader' else SLOT_BYTES
    blob = package.content['bootloader-m6-rollback.bin'] if step == 'bootloader' else package.image(step)
    actual = device.read(offset,length)
    from esptool.bin_image import ESP32C6FirmwareImage
    intact=False
    try:
        image=ESP32C6FirmwareImage(io.BytesIO(actual))
        intact=(image.checksum == image.calculate_checksum() and image.append_digest and
                image.stored_digest == image.calc_digest)
    except (ValueError,RuntimeError,IndexError,TypeError,EOFError,struct.error):
        pass
    old_kind='boot' if step=='bootloader' else 'app'
    known_old=digest(actual[:report[f'original_{old_kind}_bytes']]) == report[f'original_{old_kind}_sha256']
    matches=actual[:len(blob)] == blob
    return {'target':step, 'offset':offset, 'region_bytes':length,
            'observed_region_sha256':digest(actual),
            'already_matches':matches,'repair_allowed':not intact or known_old or matches,
            'package_sha256':package.sha256, 'uid':report['uid']}


def repair_step(package,device,report,step,approval,observed,authorization):
    require(authorization == f"REPAIR:{report['uid']}:{step}",
            "Each repair needs explicit REPAIR:full-uid:target authorization")
    inspection = repair_inspect(package,device,report,step)
    require(inspection['repair_allowed'],
            'Unknown intact image: stop for engineering review; no repair is authorized')
    require(re.fullmatch(r'[0-9a-f]{64}',observed or '') is not None and
            observed == inspection['observed_region_sha256'],
            "Target region changed or lacks independently inspected SHA-256; no write")
    if inspection['already_matches']:
        require(approval == package.sha256,"Approved manifest hash differs")
        print('REPAIR NOT NEEDED: exact approved artifact read back; no write performed')
        return
    # Loader repair cannot obtain live health while its loader is damaged. Its
    # narrow exception requires intact approved recovery, VALID metadata and an
    # intact approved other app, all checked by the ROM preflight above.
    if step == 'bootloader':
        require(report.get('recovery_boot_verified') is False,
                'Unexpected health assertion on damaged-loader repair')
    write_step(package,device,report,step,approval,report['protected_md5'],
               loader_repair=step=='bootloader')


class EsptoolDevice:
    """One explicit serial connection; only public flash code is read to host.

    Protected partitions are hashed by the target stub and only MD5 digests are
    transferred. SHA-256 readback is independent of esptool's write verification.
    """
    def __init__(self, port: str):
        from esptool import __version__
        from esptool.cmds import detect_chip
        require(__version__ == "4.12.0", "Use the reviewed esptool 4.12.0 transport")
        self.esp = detect_chip(port=port, connect_mode="default_reset")
        try:
            self.chip = self.esp.CHIP_NAME
            self.uid = "keyvalet-" + bytes(self.esp.read_mac()).hex()
            info = self.esp.get_security_info()
            self.secure_boot = bool(self.esp.get_secure_boot_enabled())
            self.flash_encrypted = info["flash_crypt_cnt"].bit_count() % 2 != 0
            require(not info["parsed_flags"]["SECURE_DOWNLOAD_ENABLE"],
                    "Secure download mode is incompatible")
            self.esp = self.esp.run_stub()
            self.esp.flash_spi_attach(0)
            size_id = self.esp.flash_id() >> 16
            self.flash_bytes = 1 << size_id if 0 < size_id < 32 else 0
        except BaseException:
            self.close()
            raise

    def read(self, offset: int, length: int) -> bytes:
        require(0 <= offset and 0 < length and offset + length <= FLASH_BYTES,
                "Read outside canonical flash")
        return self.esp.read_flash(offset, length)

    def md5(self, offset: int, length: int) -> str:
        require(offset % SECTOR == 0 and length % SECTOR == 0 and
                0 <= offset and offset + length <= FLASH_BYTES, "Invalid on-chip digest region")
        return self.esp.flash_md5sum(offset, length).lower()

    def write(self, offset: int, path: Path) -> None:
        import esptool
        from esptool import loader
        require(path.is_file() and not path.is_symlink() and
                path.parent == path.resolve().parent, "Artifact path changed")
        kind = {"bootloader-m6-rollback.bin": "bootloader",
                "keyvalet-m6-recovery.bin": "recovery",
                "keyvalet-m6-normal.bin": "normal"}.get(path.name)
        require(kind is not None, "ROM write requires an allowlisted artifact")
        write_range(offset, path.stat().st_size, kind)
        require(self.esp.IS_STUB and self.esp._port.is_open,
                "Validated stub session is unavailable; stop without reconnecting")
        # esptool handles flash erase/write and image revision checks. All
        # boundaries were independently checked before entering this call.
        # In esptool 4.12, supplying esp does NOT suppress run_stub(). --no-stub
        # skips that second upload; esp remains the already validated stub.
        # Explicit --compress preserves the normal stub write behavior.
        # Disable both whole-image reconnect/retry and same-block retries: any
        # uncertain transmission must return to the operator, not another board.
        self.esp.WRITE_FLASH_ATTEMPTS = 1
        block_attempts = loader.WRITE_BLOCK_ATTEMPTS
        try:
            loader.WRITE_BLOCK_ATTEMPTS = 1
            esptool.main(["--chip", "esp32c6", "--port", self.esp._port.port,
                          "--before", "no_reset_no_sync", "--no-stub",
                          "--after", "no_reset_stub", "write_flash", "--compress",
                          "--flash_mode", "keep", "--flash_freq", "keep",
                          "--flash_size", "keep", hex(offset), str(path)], esp=self.esp)
        finally:
            loader.WRITE_BLOCK_ATTEMPTS = block_attempts

    def close(self) -> None:
        if getattr(self, "esp", None) is not None and self.esp._port is not None:
            self.esp._port.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", type=Path, required=True)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("verify-package", help="Offline package and allowlist validation; opens no device")
    for operation in ("preflight", "write-recovery", "write-bootloader", "write-normal",
                      "inspect-repair", "repair-recovery", "repair-bootloader", "repair-normal"):
        command = sub.add_parser(operation, help="Operator-controlled ROM phase; explicit port required")
        command.add_argument("--port", required=True)
        command.add_argument("--expected-uid", required=True)
        command.add_argument("--old-bootloader", type=Path, required=True)
        command.add_argument("--old-bootloader-sha256", required=True)
        command.add_argument("--old-app", type=Path, required=True)
        command.add_argument("--old-app-sha256", required=True)
        command.add_argument("--active-slot", type=int, choices=(0, 1), required=True)
        command.add_argument("--health-port", help="explicit running recovery USB path; defaults to --port")
        command.add_argument("--phase", choices=("recovery", "bootloader", "normal"),
                             required=operation == "preflight")
        if operation == 'inspect-repair':
            command.add_argument('--target',choices=('recovery','bootloader','normal'),required=True)
        if operation.startswith(("write-",'repair-')):
            command.add_argument("--approved-manifest-sha256", required=True)
        if operation.startswith('repair-'):
            command.add_argument('--observed-region-sha256',required=True)
            command.add_argument('--authorize-repair',required=True,help='REPAIR:full-uid:target')
    args = parser.parse_args()
    try:
        package = load_package(args.package)
        if args.command == "verify-package":
            return 0
        old_boot = args.old_bootloader.read_bytes()
        old_app = args.old_app.read_bytes()
        require(digest(old_boot) == args.old_bootloader_sha256 and
                digest(old_app) == args.old_app_sha256,
                "Original artifact does not match independent accepted SHA-256")
        checked_image(args.old_bootloader)
        checked_image(args.old_app)
        repair = args.command.startswith('repair-') or args.command == 'inspect-repair'
        phase = (args.phase if args.command == "preflight" else args.target
                 if args.command == 'inspect-repair' else args.command.split('-',1)[1])
        health = None
        if phase == 'normal' or (phase == 'bootloader' and not repair):
            from m6_bootstrap_usb import capture_recovery_health
            health = capture_recovery_health(package,args.health_port or args.port,args.expected_uid)
        with EsptoolDevice(args.port) as device:
            report = preflight(package, device, args.expected_uid, old_boot, old_app,
                               phase, args.active_slot, health=health, repair=repair)
            print(json.dumps({k: v for k, v in report.items() if k != "protected_md5"},
                             indent=2, sort_keys=True))
            print("PROTECTED: on-chip digests measured for the current phase")
            if args.command.startswith("write-"):
                write_step(package, device, report, phase, args.approved_manifest_sha256,
                           report["protected_md5"])
            elif args.command == 'inspect-repair':
                print(json.dumps(repair_inspect(package,device,report,phase),indent=2,sort_keys=True))
                print('INSPECT ONLY: independently review the target digest before authorizing one repair')
            elif args.command.startswith('repair-'):
                repair_step(package,device,report,phase,args.approved_manifest_sha256,
                            args.observed_region_sha256,args.authorize_repair)
            else:
                print("PREFLIGHT OK: no writes performed")
    except (InstallError, OSError, KeyError, TypeError, IndexError, UnicodeError,
            ValueError, RuntimeError) as exc:
        parser.exit(1, f"STOP: {exc}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
