#!/usr/bin/env python3
"""Deterministic ROM bootstrap package, range, preflight and failure tests."""
from __future__ import annotations

import binascii
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from esptool.bin_image import ESP32C6FirmwareImage, ImageSegment
from maintenance_manifest import capability, manifest as ota_manifest
from package_bootstrap import bootstrap_capability
from m6_bootstrap_installer import (APP_OFFSETS, FLASH_BYTES, PARTITIONS, Package,
    EsptoolDevice, InstallError, digest, load_package, preflight, selected_slot, write_range,
    write_step)
from m6_bootstrap_usb import begin_bytes, canonical, packet, proof_parameters

UID = "keyvalet-001122abcdef"
FP = "a" * 64
OLD = "b" * 64
TABLE = (ROOT / "releases/keyvalet-m11c-p0-closeout-be41564249ab/partition-table.bin").read_bytes()


def make_image(path: Path, variant: str, marker: bool = True) -> bytes:
    image = ESP32C6FirmwareImage()
    image.flash_mode = 2
    image.flash_size_freq = (image.ROM_LOADER.FLASH_SIZES["8MB"] |
                             image.ROM_LOADER.FLASH_FREQUENCY["80m"])
    desc = bytearray(512)
    if variant != "boot":
        desc[16:48] = ("0.6.0-m6-" + variant).encode().ljust(32, b"\0")
        desc[48:80] = b"keyvalet".ljust(32, b"\0")
        desc[112:144] = b"v5.5.5".ljust(32, b"\0")
        desc[256:320] = capability(variant == "recovery")
        if marker:
            desc[320:352] = bootstrap_capability(variant == "recovery")
    segment = ImageSegment(0x40800000, bytes(desc))
    segment.name = ".data"
    image.segments = [segment]
    image.save(str(path))
    return path.read_bytes()


def package_fixture(root: Path) -> Package:
    root.mkdir()
    blobs = {
        "bootloader-m6-rollback.bin": make_image(root / "bootloader-m6-rollback.bin", "boot"),
        "keyvalet-m6-normal.bin": make_image(root / "keyvalet-m6-normal.bin", "normal"),
        "keyvalet-m6-recovery.bin": make_image(root / "keyvalet-m6-recovery.bin", "recovery"),
        "partition-table.bin": TABLE,
    }
    release = "fixture-immutable-1"
    for variant in ("normal", "recovery"):
        blobs[f"{variant}.ota.manifest"] = ota_manifest(
            blobs[f"keyvalet-m6-{variant}.bin"], variant == "recovery", release, digest(TABLE))
    for name, data in blobs.items():
        (root / name).write_bytes(data)
    m = {"schema": "keyvalet-commissioned-bootstrap-v2", "firmware": "0.6.0-m6",
         "hardware": "keyvalet-v0.4.2", "chip": "esp32c6", "esp_idf": "v5.5.5",
         "flash_bytes": FLASH_BYTES, "flash_mode": "dio", "flash_frequency_mhz": 80,
         "bootloader_rollback": True, "installation_authorized": False,
         "bootstrap_usb_protocol": "KEYVALET-BOOTSTRAP-V1;M5-authority;physical-release;select-adopt-only",
         "migration_automatic": False, "operational_enabled": False,
         "maintenance_release_id": release,
         "offsets": {"bootloader": 0, "partition_table": 0x8000,
                     "application_slots": list(APP_OFFSETS)},
         "partitions": [dict(name=n, type=t, subtype=s, offset=o, bytes=b)
                        for n, t, s, o, b in PARTITIONS],
         "files": {name: {"bytes": len(data), "sha256": digest(data)}
                   for name, data in blobs.items()}}
    (root / "bootstrap.json").write_text(json.dumps(m, sort_keys=True))
    return load_package(root)


class FakeDevice:
    def __init__(self, boot: bytes, old: bytes):
        self.chip = "ESP32-C6"
        self.flash_bytes = FLASH_BYTES
        self.secure_boot = self.flash_encrypted = False
        self.uid = UID
        self.flash = bytearray(b"\xff" * FLASH_BYTES)
        self.flash[0:len(boot)] = boot
        self.flash[0x8000:0x8000+len(TABLE)] = TABLE
        struct.pack_into("<I", self.flash, 0xd000, 1)
        struct.pack_into("<I", self.flash, 0xd000+24, 2)
        struct.pack_into("<I", self.flash, 0xd000+28,
                         binascii.crc32(struct.pack("<I", 1), 0xffffffff))
        for offset in APP_OFFSETS:
            self.flash[offset:offset+len(old)] = old
        self.interrupt = False
        self.corrupt_write = False
        self.writes = []

    def read(self, offset, length):
        return bytes(self.flash[offset:offset+length])

    def md5(self, offset, length):
        return hashlib.md5(self.read(offset, length)).hexdigest()

    def write(self, offset, path):
        data = path.read_bytes()
        self.writes.append((offset, len(data)))
        end = offset + ((len(data) + 4095) // 4096) * 4096
        self.flash[offset:end] = b"\xff" * (end - offset)
        self.flash[offset:offset+(len(data)//2 if self.interrupt else len(data))] = data[:len(data)//2] if self.interrupt else data
        if self.corrupt_write:
            self.flash[offset+10] ^= 1


def rejects(fn, *args):
    try:
        fn(*args)
    except (InstallError, ValueError, KeyError, TypeError, RuntimeError):
        return
    raise AssertionError("Unsafe input accepted")


class BootstrapInstallerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="keyvalet-installer-test-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "package"
        self.pkg = package_fixture(self.root)
        self.old_boot = make_image(Path(self.tmp.name) / "old-boot.bin", "boot")
        self.old_app = make_image(Path(self.tmp.name) / "old-app.bin", "boot")
        self.device = FakeDevice(self.old_boot, self.old_app)
        self.approval = digest((self.root / "bootstrap.json").read_bytes())

    def test_package_rejections(self):
        mpath = self.root / "bootstrap.json"
        baseline = mpath.read_text()
        for mutation in (lambda m: m["offsets"].update(application_slots=[0x9000, 0x290000]),
                         lambda m: m.update(schema="keyvalet-commissioned-bootstrap-v1"),
                         lambda m: m.update(bootstrap_usb_protocol="generic"),
                         lambda m: m.update(chip="esp32s3"),
                         lambda m: m.update(installation_authorized=True),
                         lambda m: m["partitions"][0].update(offset=0xa000),
                         lambda m: m["files"]["keyvalet-m6-normal.bin"].update(sha256="0"*64)):
            m = json.loads(baseline)
            mutation(m)
            mpath.write_text(json.dumps(m))
            rejects(load_package, self.root)
        mpath.write_text("{")
        rejects(load_package, self.root)
        mpath.write_text(baseline[:-1] + ', "chip": "esp32c6"}')
        rejects(load_package, self.root)
        mpath.write_text(baseline)
        image = self.root / "keyvalet-m6-normal.bin"
        actual = image.read_bytes()
        image.write_bytes(actual[:-1] + bytes((actual[-1] ^ 1,)))
        rejects(load_package, self.root)
        wrong_image = make_image(image, "wrong")
        m = json.loads(baseline)
        m["files"][image.name] = {"bytes": len(wrong_image),
                                   "sha256": digest(wrong_image)}
        mpath.write_text(json.dumps(m))
        rejects(load_package, self.root)
        no_bridge = make_image(image, "normal", marker=False)
        m["files"][image.name] = {"bytes": len(no_bridge), "sha256": digest(no_bridge)}
        mpath.write_text(json.dumps(m))
        rejects(load_package, self.root)
        image.write_bytes(actual)
        mpath.write_text(baseline)
        load_package(self.root)

    def test_offset_allowlist(self):
        for address in (0x8000, 0x9000, 0xd000, 0x510000, 0x790000, 0x7a0000):
            rejects(write_range, address, 1, "normal")
        rejects(write_range, 0x10000, 0x280001, "normal")
        rejects(write_range, 0x290000, 0x280001, "recovery")
        rejects(write_range, 0, 0x8001, "bootloader")
        rejects(write_range, 0x10000, 32, "bootloader")
        self.assertEqual(write_range(0, len(self.pkg.content["bootloader-m6-rollback.bin"]), "bootloader")[0], 0)

    def test_selection_and_incompatible_devices(self):
        rejects(selected_slot, b"\xff" * 0x2000)
        data = bytearray(b"\xff" * 0x2000)
        struct.pack_into("<I", data, 0x1000, 2)
        struct.pack_into("<I", data, 0x1000 + 24, 2)
        struct.pack_into("<I", data, 0x1000 + 28, binascii.crc32(struct.pack("<I", 2), 0xffffffff))
        self.assertEqual(selected_slot(data), 1)
        data[0x1000+28] ^= 1
        rejects(selected_slot, data)
        for attribute, wrong in (("chip", "ESP32-S3"), ("flash_bytes", 0x400000),
                                 ("uid", "keyvalet-001122abcdee"), ("flash_encrypted", True),
                                 ("secure_boot", True)):
            device = FakeDevice(self.old_boot, self.old_app)
            setattr(device, attribute, wrong)
            rejects(preflight, self.pkg, device, UID, self.old_boot, self.old_app)
        rejects(preflight, self.pkg, self.device, "keyvalet-ffffffffffff", self.old_boot, self.old_app)

    def test_three_rom_phases_and_protected_partitions(self):
        initial = preflight(self.pkg, self.device, UID, self.old_boot, self.old_app)
        rejects(write_step, self.pkg, self.device, initial, "recovery", "0"*64, initial["protected_md5"])
        self.assertEqual(self.device.writes, [])
        write_step(self.pkg, self.device, initial, "recovery", self.approval, initial["protected_md5"])
        recovery = preflight(self.pkg, self.device, UID, self.old_boot, self.old_app, "bootloader", 0)
        write_step(self.pkg, self.device, recovery, "bootloader", self.approval, recovery["protected_md5"])
        normal = preflight(self.pkg, self.device, UID, self.old_boot, self.old_app, "normal", 0)
        write_step(self.pkg, self.device, normal, "normal", self.approval, normal["protected_md5"])
        self.assertEqual([offset for offset, _ in self.device.writes], [0x10000, 0, 0x290000])
        for name, expected in initial["protected_md5"].items():
            partition = next(p for p in PARTITIONS if p[0] == name)
            self.assertEqual(self.device.md5(partition[3], partition[4]), expected)

    def test_interrupted_write_stops_before_next_phase(self):
        initial = preflight(self.pkg, self.device, UID, self.old_boot, self.old_app)
        self.device.interrupt = True
        rejects(write_step, self.pkg, self.device, initial, "recovery", self.approval, initial["protected_md5"])
        rejects(preflight, self.pkg, self.device, UID, self.old_boot, self.old_app, "bootloader", 0)
        self.assertEqual(len(self.device.writes), 1)

    def test_readback_and_protected_mismatch(self):
        initial = preflight(self.pkg, self.device, UID, self.old_boot, self.old_app)
        self.device.corrupt_write = True
        rejects(write_step, self.pkg, self.device, initial, "recovery", self.approval,
                initial["protected_md5"])
        self.assertEqual(len(self.device.writes), 1)
        self.device = FakeDevice(self.old_boot, self.old_app)
        initial = preflight(self.pkg, self.device, UID, self.old_boot, self.old_app)
        self.device.flash[0x510000] ^= 1
        rejects(write_step, self.pkg, self.device, initial, "recovery", self.approval,
                initial["protected_md5"])
        self.assertEqual(self.device.writes, [])

    def test_esptool_adapter_write_contract(self):
        import esptool
        adapter = EsptoolDevice.__new__(EsptoolDevice)
        adapter.esp = object()
        calls = []
        original = esptool.main
        esptool.main = lambda argv, esp: calls.append((argv, esp))
        try:
            adapter.write(0x10000, self.root / "keyvalet-m6-recovery.bin")
            rejects(adapter.write, 0x8000, self.root / "keyvalet-m6-recovery.bin")
        finally:
            esptool.main = original
        self.assertEqual(len(calls), 1)
        argv, esp = calls[0]
        self.assertIs(esp, adapter.esp)
        self.assertEqual(argv[-2], "0x10000")
        self.assertEqual(argv[argv.index("--flash_mode") + 1], "keep")
        self.assertNotIn("erase_flash", argv)
        self.assertNotIn("0x8000", argv)

    def test_usb_contract_and_recovery_instructions(self):
        b = begin_bytes("select", UID, FP, OLD, self.pkg.image("normal"),
                        self.pkg.image("recovery"), self.pkg.content["bootloader-m6-rollback.bin"])
        self.assertEqual(len(b), 195)
        self.assertEqual(proof_parameters("select"), bytes(64))
        n = bytes(range(32))
        self.assertTrue(canonical(b, n, bytes(64)).startswith("KEYVALET-BOOTSTRAP-V1\n"))
        self.assertNotEqual(canonical(b, n, bytes(64)),
                            canonical(b, bytes(reversed(n)), bytes(64)))
        self.assertEqual(packet(bytes(129))[:6], b"IMPROV")
        rejects(begin_bytes, "select", UID[:-1] + "g", FP, OLD,
                self.pkg.image("normal"), self.pkg.image("recovery"),
                self.pkg.content["bootloader-m6-rollback.bin"])
        doc = (ROOT / "docs/M6_BOOTSTRAP_INSTALLER.md").read_text()
        for phrase in ("ROM recovery", "readback", "normal trial", "rollback",
                       "five-second", "M5 authority", "TLS", "Wi-Fi", "no erase-all"):
            self.assertIn(phrase, doc)


if __name__ == "__main__":
    unittest.main()
