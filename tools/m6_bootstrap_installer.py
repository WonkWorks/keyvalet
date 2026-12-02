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

from package_firmware import APP_OFFSETS, FLASH_BYTES, PARTITIONS, PARTITION_SHA256, SLOT_BYTES, checked_image
from maintenance_manifest import capability, manifest as ota_manifest
from package_bootstrap import bootstrap_capability

BOOT_END = 0x8000
TABLE_OFFSET = 0x8000
TABLE_BYTES = 0xC00
OTA_OFFSET = 0xD000
OTA_BYTES = 0x2000
SECTOR = 0x1000
FILES = ("bootloader-m6-rollback.bin", "keyvalet-m6-normal.bin",
         "keyvalet-m6-recovery.bin", "partition-table.bin",
         "normal.ota.manifest", "recovery.ota.manifest")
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
    try:
        m = json.loads(manifest_path.read_text(), object_pairs_hook=unique_object)
    except (ValueError, UnicodeError) as exc:
        raise InstallError("Malformed bootstrap manifest") from exc
    require(isinstance(m, dict) and m.get("schema") == "keyvalet-commissioned-bootstrap-v2" and
            m.get("firmware") == "0.6.0-m6" and m.get("hardware") == "keyvalet-v0.4.2" and
            m.get("chip") == "esp32c6" and m.get("esp_idf") == "v5.5.5" and
            m.get("flash_bytes") == FLASH_BYTES and m.get("flash_mode") == "dio" and
            m.get("flash_frequency_mhz") == 80 and m.get("bootloader_rollback") is True and
            m.get("installation_authorized") is False and m.get("migration_automatic") is False and
            m.get("operational_enabled") is False and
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
    for variant in ("normal", "recovery"):
        name = f"keyvalet-m6-{variant}.bin"
        require(len(content[name]) <= SLOT_BYTES, "Application exceeds OTA slot")
        _image(root / name, f"0.6.0-m6-{variant}", variant == "recovery")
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
    return Package(root, m, content)


def selected_slot(otadata: bytes) -> int:
    """Decode only the unambiguous two-slot SDK OTA selection, never repair it."""
    require(len(otadata) == OTA_BYTES, "Incomplete OTA selection read")
    require(otadata != b"\xff" * OTA_BYTES,
            "Erased OTA metadata cannot establish recovery VALID without forbidden host otadata write")
    entries = []
    for sector in (0, SECTOR):
        seq, = struct.unpack_from("<I", otadata, sector)
        state, crc = struct.unpack_from("<II", otadata, sector + 24)
        if seq not in (0, 0xFFFFFFFF) and state not in (3, 4) and crc == binascii.crc32(
                struct.pack("<I", seq), 0xFFFFFFFF):
            require(seq <= 0x7ffffffe, "OTA sequence wrap requires separate review")
            require(state in (0, 1, 2, 0xFFFFFFFF), "Unsupported OTA state")
            entries.append((seq, (seq - 1) % 2))
    require(entries and (len(entries) == 1 or entries[0][0] != entries[1][0]),
            "Unknown or ambiguous OTA selection; stop")
    return max(entries)[1]


def preflight(package: Package, device, expected_uid: str, old_boot: bytes,
              old_app: bytes, phase: str = "recovery", active_slot: int | None = None) -> dict:
    """Read only public firmware/selector data and on-chip hashes of protected data."""
    require(re.fullmatch(r"keyvalet-[0-9a-f]{12}", expected_uid) is not None,
            "Expected full UID required")
    require(device.chip == "ESP32-C6" and device.flash_bytes == FLASH_BYTES and
            not device.secure_boot and not device.flash_encrypted,
            "Incompatible chip, flash or security mode")
    require(device.uid == expected_uid, "eFuse MAC/full UID differs from accepted inventory")
    require(device.read(TABLE_OFFSET, TABLE_BYTES) == package.content["partition-table.bin"],
            "Physical partition table differs")
    slot = selected_slot(device.read(OTA_OFFSET, OTA_BYTES))
    require(active_slot is None or slot == active_slot, "OTA selection moved unexpectedly")
    require(phase in ("recovery", "bootloader", "normal"), "Unknown phase")
    require(0 < len(old_boot) and rounded(len(old_boot)) <= BOOT_END and
            0 < len(old_app) <= SLOT_BYTES, "Original artifacts exceed their regions")
    current_boot = old_boot if phase != "normal" else package.content["bootloader-m6-rollback.bin"]
    current_active = old_app if phase == "recovery" else package.image("recovery")
    require(device.read(0, len(current_boot)) == current_boot,
            "Current bootloader differs from approved artifact")
    require(device.read(APP_OFFSETS[slot], len(current_active)) == current_active,
            "Selected application differs from approved artifact")
    require(device.read(APP_OFFSETS[1-slot], len(old_app)) == old_app,
            "Fallback application differs from approved M5 artifact")
    protected = {name: device.md5(offset, length) for name, _, _, offset, length in PARTITIONS
                 if name in ("nvs", "otadata", "phy_init", "journal", "replay_nvs", "tls_nvs")}
    require(all(re.fullmatch(r"[0-9a-f]{32}", value) for value in protected.values()),
            "Protected-region on-chip digest unavailable")
    return {"uid": expected_uid, "active_slot": slot, "recovery_offset": APP_OFFSETS[slot],
            "normal_offset": APP_OFFSETS[1-slot], "original_boot_sha256": digest(old_boot),
            "original_app_sha256": digest(old_app), "protected_md5": protected,
            "recovery_boot_verified": phase in ("bootloader", "normal"),
            "bootloader_readback_verified": phase == "normal"}


def verify_write(device, offset: int, artifact: bytes, kind: str) -> None:
    write_range(offset, len(artifact), kind)
    actual = device.read(offset, len(artifact))
    require(digest(actual) == digest(artifact),
            f"READBACK MISMATCH at {offset:#x}; STOP; enter manual ROM recovery")
    print(f"READBACK OK {kind} {offset:#x} bytes={len(artifact)} sha256={digest(actual)}")


def write_step(package: Package, device, report: dict, step: str,
               approval: str, expected_protected: dict[str, str]) -> None:
    """One guarded ROM write per invocation; interruption never advances a phase."""
    require(approval == digest((package.root / "bootstrap.json").read_bytes()),
            "Explicit exact bootstrap.json SHA-256 approval required")
    require(expected_protected == report["protected_md5"],
            "Protected-region baseline changed")
    for name, expected in expected_protected.items():
        part = next(p for p in PARTITIONS if p[0] == name)
        require(device.md5(part[3], part[4]) == expected,
                f"Protected {name} changed before write; STOP")
    if step == "recovery":
        offset, kind, blob = report["recovery_offset"], step, package.image(step)
    elif step == "bootloader":
        offset, kind, blob = 0, step, package.content["bootloader-m6-rollback.bin"]
        require(report.get("recovery_boot_verified") is True,
                "Recovery boot/VALID health must be independently confirmed first")
    elif step == "normal":
        offset, kind, blob = report["normal_offset"], step, package.image(step)
        require(report.get("recovery_boot_verified") is True and
                report.get("bootloader_readback_verified") is True,
                "Recovery and rollback bootloader must be verified first")
    else:
        raise InstallError("Unknown installation step")
    write_range(offset, len(blob), kind)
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


class EsptoolDevice:
    """One explicit serial connection; only public flash code is read to host.

    Protected partitions are hashed by the target stub and only MD5 digests are
    transferred. SHA-256 readback is independent of esptool's write verification.
    """
    def __init__(self, port: str):
        from esptool.cmds import detect_chip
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
        require(path.is_file() and not path.is_symlink() and
                path.parent == path.resolve().parent, "Artifact path changed")
        kind = {"bootloader-m6-rollback.bin": "bootloader",
                "keyvalet-m6-recovery.bin": "recovery",
                "keyvalet-m6-normal.bin": "normal"}.get(path.name)
        require(kind is not None, "ROM write requires an allowlisted artifact")
        write_range(offset, path.stat().st_size, kind)
        # esptool handles flash erase/write and image revision checks. All
        # boundaries were independently checked before entering this call.
        esptool.main(["--chip", "esp32c6", "--before", "no_reset_no_sync",
                      "--after", "no_reset_stub", "write_flash",
                      "--flash_mode", "keep", "--flash_freq", "keep",
                      "--flash_size", "keep", hex(offset), str(path)], esp=self.esp)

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
    for operation in ("preflight", "write-recovery", "write-bootloader", "write-normal"):
        command = sub.add_parser(operation, help="Operator-controlled ROM phase; explicit port required")
        command.add_argument("--port", required=True)
        command.add_argument("--expected-uid", required=True)
        command.add_argument("--old-bootloader", type=Path, required=True)
        command.add_argument("--old-bootloader-sha256", required=True)
        command.add_argument("--old-app", type=Path, required=True)
        command.add_argument("--old-app-sha256", required=True)
        command.add_argument("--active-slot", type=int, choices=(0, 1), required=True)
        command.add_argument("--phase", choices=("recovery", "bootloader", "normal"),
                             required=operation == "preflight")
        if operation.startswith("write-"):
            command.add_argument("--approved-manifest-sha256", required=True)
            if operation != "write-recovery":
                command.add_argument("--recovery-health-confirmed", action="store_true")
            if operation == "write-normal":
                command.add_argument("--rollback-loader-confirmed", action="store_true")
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
        phase = args.phase if args.command == "preflight" else args.command.removeprefix("write-")
        if phase in ("bootloader", "normal"):
            require(args.command == "preflight" or args.recovery_health_confirmed,
                    "Independent recovery boot and VALID health confirmation required")
        if phase == "normal":
            require(args.command == "preflight" or args.rollback_loader_confirmed,
                    "Independent rollback-loader readback confirmation required")
        with EsptoolDevice(args.port) as device:
            report = preflight(package, device, args.expected_uid, old_boot, old_app,
                               phase, args.active_slot)
            print(json.dumps({k: v for k, v in report.items() if k != "protected_md5"},
                             indent=2, sort_keys=True))
            print("PROTECTED: on-chip digests measured for the current phase")
            if args.command.startswith("write-"):
                write_step(package, device, report, phase, args.approved_manifest_sha256,
                           report["protected_md5"])
            else:
                print("PREFLIGHT OK: no writes performed")
    except (InstallError, OSError, KeyError, TypeError, IndexError, UnicodeError,
            ValueError, RuntimeError) as exc:
        parser.exit(1, f"STOP: {exc}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
