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
import time
from unittest.mock import patch
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from esptool.bin_image import ESP32C6FirmwareImage, ImageSegment
from maintenance_manifest import capability, manifest as ota_manifest
from package_bootstrap import bootstrap_capability
from m6_bootstrap_installer import (APP_OFFSETS, FLASH_BYTES, PARTITIONS, Package,
    EsptoolDevice, InstallError, digest, load_package, preflight, selected_slot, write_range,
    write_step,repair_inspect,repair_step)
from m6_bootstrap_usb import begin_bytes, canonical, packet, proof_parameters, capture_recovery_health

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
        identity=b'aaaaaaaaaaaa-clean-'+(b'recovery' if variant=='recovery' else b'production')
        desc[352:352+len(identity)] = identity
        desc[144:176]=bytes([0x55])*32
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
    records={}
    for variant in ('normal','recovery'):
        records[variant]={'source_commit':'a'*40,'source_tree':'b'*40,'idf_commit':'c'*40,
            'mbedtls_commit':'d'*40,'compiler':'fixture compiler','esptool_version':'fixture','idf_version':'v5.5.5',
            'embedded_identity':'aaaaaaaaaaaa-clean-'+('production' if variant=='normal' else 'recovery'),
            'elf_sha256':'55'*32,'configuration_sha256':'66'*32,
            'bootloader_configuration_sha256':'77'*32,
            'application_sha256':digest(blobs[f'keyvalet-m6-{variant}.bin']),
            'bootloader_sha256':digest(blobs['bootloader-m6-rollback.bin'])}
    blobs['source-provenance.json']=json.dumps(dict(schema='keyvalet-bootstrap-provenance-v1',**records)).encode()
    for name, data in blobs.items():
        (root / name).write_bytes(data)
    m = {"schema": "keyvalet-commissioned-bootstrap-v2", "firmware": "0.6.0-m6",
         "hardware": "keyvalet-v0.4.2", "chip": "esp32c6", "esp_idf": "v5.5.5",
         "flash_bytes": FLASH_BYTES, "flash_mode": "dio", "flash_frequency_mhz": 80,
         "bootloader_rollback": True, "installation_authorized": False,
         "bootstrap_usb_protocol": "KEYVALET-BOOTSTRAP-V1;M5-authority;physical-release;select-adopt-only",
         "migration_automatic": False, "operational_enabled": False,
         "maintenance_release_id": release, "maintenance_state_format": 2,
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
        self.disconnect_after_write = False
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
        if self.disconnect_after_write:
            raise OSError('simulated lost connection after durable write')


def rejects(fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except (InstallError, ValueError, KeyError, TypeError, RuntimeError, OSError):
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

    def health(self):
        return {'uid':UID,'package_sha256':self.pkg.sha256,
                'image_sha256':digest(self.pkg.image('recovery')),
                'offset':0x10000,'state':2,'trust':2,'flags':15,'boot':'1'*32,'observed':time.monotonic()}

    def test_package_rejections(self):
        mpath = self.root / "bootstrap.json"
        baseline = mpath.read_text()
        for mutation in (lambda m: m["offsets"].update(application_slots=[0x9000, 0x290000]),
                         lambda m: m.update(schema="keyvalet-commissioned-bootstrap-v1"),
                         lambda m: m.update(bootstrap_usb_protocol="generic"),
                         lambda m: m.update(chip="esp32s3"),
                         lambda m: m.update(installation_authorized=True),
                         lambda m: m.update(maintenance_state_format=1),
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

    def test_provenance_rejections(self):
        from bootstrap_provenance import capture
        (self.root/'project_description.json').write_text(json.dumps({'project_path':str(self.root)}))
        with patch('bootstrap_provenance.run',return_value=' M main/bootstrap_usb.c'):
            rejects(capture,self.root,'normal')
        path=self.root/'source-provenance.json';original=path.read_bytes()
        manifest=self.root/'bootstrap.json';baseline=manifest.read_text()
        for field,value in (('embedded_identity','aaaaaaaaaaaa-dirty-production'),
                            ('source_commit','e'*40),('elf_sha256','bad')):
            record=json.loads(original);record['normal'][field]=value
            data=json.dumps(record).encode();path.write_bytes(data)
            m=json.loads(baseline);m['files'][path.name]={'bytes':len(data),'sha256':digest(data)}
            manifest.write_text(json.dumps(m));rejects(load_package,self.root)
        path.write_bytes(original);manifest.write_text(baseline)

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
        rejects(preflight,self.pkg,self.device,UID,self.old_boot,self.old_app,'bootloader',0)
        recovery = preflight(self.pkg, self.device, UID, self.old_boot, self.old_app, "bootloader", 0,health=self.health())
        write_step(self.pkg, self.device, recovery, "bootloader", self.approval, recovery["protected_md5"])
        normal = preflight(self.pkg, self.device, UID, self.old_boot, self.old_app, "normal", 0,health=self.health())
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

    def test_recovery_health_binding(self):
        self.device.flash[0x10000:0x10000+len(self.pkg.image('recovery'))]=self.pkg.image('recovery')
        for field,value in (('uid','keyvalet-ffffffffffff'),('package_sha256','0'*64),
                            ('image_sha256','0'*64),('offset',0x290000),('state',1),
                            ('flags',7),('trust',3),('observed',time.monotonic()-121)):
            evidence=self.health();evidence[field]=value
            with self.subTest(field=field):
                rejects(preflight,self.pkg,self.device,UID,self.old_boot,self.old_app,
                        'bootloader',0,health=evidence)

    def test_live_health_nonce_no_file_interface(self):
        nonce=bytes(range(16))
        raw=(b'\x01\x0f'+UID.encode()+bytes([1])*16+nonce+
             bytes.fromhex(self.pkg.sha256)+bytes.fromhex(digest(self.pkg.image('recovery')))+
             struct.pack('<I',0x10000)+b'\x02\x02')
        with patch('m6_bootstrap_usb.open_serial',return_value=123), \
             patch('m6_bootstrap_usb.os.close'), \
             patch('m6_bootstrap_usb.secrets.token_bytes',return_value=nonce):
            with patch('m6_bootstrap_usb.UsbDevice.rpc',return_value=[raw.hex()]) as rpc:
                evidence=capture_recovery_health(self.pkg,'explicit-fake-port',UID)
                self.assertEqual(evidence['uid'],UID)
                self.assertEqual(rpc.call_args.args[0][0],4)
            for offset in (0,1,2,23,39,55,87,123,124):
                bad=bytearray(raw);bad[offset]^=1
                # A nonzero boot identity is echoed, not compared to a prior
                # boot; fresh nonce and ROM image/selection are the bindings.
                if offset==23: bad[23:39]=bytes(16)
                with patch('m6_bootstrap_usb.UsbDevice.rpc',return_value=[bad.hex()]):
                    rejects(capture_recovery_health,self.pkg,'explicit-fake-port',UID)

    def test_bounded_repairs(self):
        for step in ('recovery','bootloader','normal'):
            with self.subTest(step=step):
                self.device=FakeDevice(self.old_boot,self.old_app)
                if step!='recovery':
                    self.device.flash[0x10000:0x10000+len(self.pkg.image('recovery'))]=self.pkg.image('recovery')
                if step=='normal':
                    blob=self.pkg.content['bootloader-m6-rollback.bin']
                    self.device.flash[:len(blob)]=blob
                offset={'recovery':0x10000,'bootloader':0,'normal':0x290000}[step]
                self.device.flash[offset:offset+500]=bytes(500)
                report=preflight(self.pkg,self.device,UID,self.old_boot,self.old_app,step,0,
                                 health=self.health() if step=='normal' else None,repair=True)
                inspection=repair_inspect(self.pkg,self.device,report,step)
                self.assertFalse(inspection['already_matches'])
                rejects(repair_step,self.pkg,self.device,report,step,self.approval,
                        '0'*64,f'REPAIR:{UID}:{step}')
                rejects(repair_step,self.pkg,self.device,report,step,self.approval,
                        inspection['observed_region_sha256'],'yes')
                self.assertEqual(self.device.writes,[])
                repair_step(self.pkg,self.device,report,step,self.approval,
                            inspection['observed_region_sha256'],f'REPAIR:{UID}:{step}')
                self.assertEqual(len(self.device.writes),1)
                current=repair_inspect(self.pkg,self.device,report,step)
                self.assertTrue(current['already_matches'])
                repair_step(self.pkg,self.device,report,step,self.approval,
                            current['observed_region_sha256'],f'REPAIR:{UID}:{step}')
                self.assertEqual(len(self.device.writes),1)

    def test_lost_ack_is_inspected_without_rewrite(self):
        report=preflight(self.pkg,self.device,UID,self.old_boot,self.old_app)
        self.device.disconnect_after_write=True
        rejects(write_step,self.pkg,self.device,report,'recovery',self.approval,report['protected_md5'])
        self.device.disconnect_after_write=False
        report=preflight(self.pkg,self.device,UID,self.old_boot,self.old_app,'recovery',0,repair=True)
        inspection=repair_inspect(self.pkg,self.device,report,'recovery')
        self.assertTrue(inspection['already_matches'])
        repair_step(self.pkg,self.device,report,'recovery',self.approval,
                    inspection['observed_region_sha256'],f'REPAIR:{UID}:recovery')
        self.assertEqual(len(self.device.writes),1)

    def test_repairs_reject_unsafe_context(self):
        for state in (0,1):
            data=bytearray(self.device.flash[0xd000:0xf000]);struct.pack_into('<I',data,24,state)
            rejects(selected_slot,data)
        for offset in (0x8000,0x290000):
            device=FakeDevice(self.old_boot,self.old_app);device.flash[offset]^=1
            rejects(preflight,self.pkg,device,UID,self.old_boot,self.old_app,'recovery',0,repair=True)
        # Corrupt OTA data and a changed accepted slot never authorize repairs.
        self.device.flash[0xd000+28]^=1
        rejects(preflight,self.pkg,self.device,UID,self.old_boot,self.old_app,'recovery',0,repair=True)

    def test_unknown_intact_repair_target_is_not_overwritten(self):
        unknown=make_image(Path(self.tmp.name)/'unknown.bin','unapproved')
        self.device.flash[0x10000:0x10000+len(unknown)]=unknown
        report=preflight(self.pkg,self.device,UID,self.old_boot,self.old_app,'recovery',0,repair=True)
        inspection=repair_inspect(self.pkg,self.device,report,'recovery')
        self.assertFalse(inspection['repair_allowed'])
        rejects(repair_step,self.pkg,self.device,report,'recovery',self.approval,
                inspection['observed_region_sha256'],f'REPAIR:{UID}:recovery')
        self.assertEqual(self.device.writes,[])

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
        adapter.esp = SimpleNamespace(IS_STUB=True,
            _port=SimpleNamespace(is_open=True,port='offline-fixture'))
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
        self.assertIn('--no-stub',argv)
        self.assertIn('--compress',argv)
        self.assertEqual(argv[argv.index('--port')+1],'offline-fixture')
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
