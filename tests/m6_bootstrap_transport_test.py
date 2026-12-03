#!/usr/bin/env python3
"""Offline esptool 4.12 entry point + real RAM/flash loader methods.

Only connection discovery and device I/O are modeled. No serial port is opened.
The production installer, CLI parser/dispatch, stub uploader/overlap guard and
compressed flash writer remain under test (not replaced by call recorders).
"""
import contextlib
import io
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch
import zlib

from m6_bootstrap_installer_test import FakeDevice, UID, package_fixture, make_image
import esptool
from esptool import loader
from esptool.targets.esp32c6 import ESP32C6ROM, ESP32C6StubLoader
from esptool.util import FatalError
from serial import SerialException
from m6_bootstrap_installer import EsptoolDevice, InstallError, preflight, write_step


class Port:
    port = 'offline-red-only'
    baudrate = 115200

    def __init__(self):
        self.is_open = True
        self.closes = 0

    def close(self):
        self.is_open = False
        self.closes += 1

    def open(self):
        raise AssertionError('No implicit reopen/reconnect is permitted')


class DeviceIO:
    """Public device responses and byte-level RAM/flash command boundary."""
    def get_security_info(self):
        return {'flash_crypt_cnt': 0,
                'parsed_flags': {'SECURE_DOWNLOAD_ENABLE': False}}

    def get_secure_boot_enabled(self): return False
    def read_mac(self, kind='BASE_MAC'):
        return bytes.fromhex(self.model.uid[9:]) if kind == 'BASE_MAC' else None
    def flash_id(self): return 0x174020
    def flash_spi_attach(self, value): self.model.events.append(('attach', value))
    def get_chip_description(self): return 'ESP32-C6 offline'
    def get_chip_features(self): return []
    def get_crystal_freq(self): return 40
    def get_usb_mode(self): return None
    def get_chip_revision(self): return 2
    def get_major_chip_version(self): return 0
    def get_encrypted_download_disabled(self): return False
    def run_spiflash_command(self, command):
        self.model.events.append(('spi', command))
    def flash_set_parameters(self, size):
        if size != 0x800000: raise AssertionError('Unexpected flash geometry')
    def read(self): return b'OHAI'
    def flush_input(self): pass
    def read_flash(self, offset, length):
        data = self.model.read(offset, length)
        if self.model.corrupt_readback and self.model.begins and offset == 0x10000:
            data = bytes([data[0] ^ 1]) + data[1:]
        return data
    def connect(self, *args, **kwargs):
        raise AssertionError('Reconnection would bypass guarded preflight')
    def hard_reset(self): raise AssertionError('No post-write reset')
    def soft_reset(self, *args): raise AssertionError('No post-write reset')

    def check_command(self, description, command, data=b'', *args, **kwargs):
        m = self.model
        if not self._port.is_open: raise SerialException('Closed offline port')
        m.events.append(('command', command))
        if command == self.ESP_MEM_BEGIN:
            if m.fail_stub: raise FatalError('Offline RAM initialization failure')
            m.uploads += 1
        elif command == self.ESP_FLASH_DEFL_BEGIN:
            if m.failure == 'before_begin':
                raise SerialException('Offline failure before flash transmission')
            size, _, _, offset = struct.unpack_from('<IIII', data)
            m.begins += 1
            m.offset = offset
            m.decompress = zlib.decompressobj()
            m.flash[offset:offset+((size+4095)//4096)*4096] = b'\xff'*(((size+4095)//4096)*4096)
            if m.failure == 'after_begin':
                raise SerialException('Offline lost ACK after possible erase')
        elif command == self.ESP_FLASH_DEFL_DATA:
            m.blocks += 1
            decoded = m.decompress.decompress(data[16:])
            m.flash[m.offset:m.offset+len(decoded)] = decoded
            m.offset += len(decoded)
            if m.failure == 'after_data':
                raise SerialException('Offline lost ACK after durable write')
            if m.failure == 'block_timeout':
                raise FatalError('Offline block timeout after possible write')
        elif command == self.ESP_FLASH_DEFL_END:
            if m.drift: m.flash[0x510000] ^= 1
        elif command == self.ESP_SPI_FLASH_MD5:
            offset, size = struct.unpack_from('<II', data)
            return bytes.fromhex(m.md5(offset, size))
        else:
            if command not in (self.ESP_MEM_DATA, self.ESP_MEM_END):
                raise AssertionError(f'Unexpected device command {command:#x}')
        return b''


class ROM(DeviceIO, ESP32C6ROM):
    def __init__(self, model):
        self.model = model
        self._port = Port()
        self.secure_download_mode = False
        self.sync_stub_detected = False
        self._trace_enabled = False
        self.cache = {}


class Stub(DeviceIO, ESP32C6StubLoader):
    def __init__(self, rom):
        self.model = rom.model
        super().__init__(rom)


ROM.STUB_CLASS = Stub


class TransportTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='keyvalet-transport-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.output = io.StringIO()
        self.capture = contextlib.redirect_stdout(self.output)
        self.capture.__enter__()
        self.addCleanup(self.capture.__exit__, None, None, None)
        self.package = package_fixture(self.root/'package')
        self.old_boot = make_image(self.root/'old-boot.bin', 'boot')
        self.old_app = make_image(self.root/'old-app.bin', 'boot')
        self.model = FakeDevice(self.old_boot, self.old_app)
        self.model.events = []
        self.model.uploads = self.model.begins = self.model.blocks = 0
        self.model.fail_stub = self.model.corrupt_readback = self.model.drift = False
        self.model.failure = None
        self.rom = ROM(self.model)
        self.detect = patch('esptool.cmds.detect_chip', return_value=self.rom).start()
        self.addCleanup(patch.stopall)
        # Fail hard if production code tries to discover/open any physical port.
        patch('esptool.get_port_list', side_effect=AssertionError('Port enumeration')).start()
        patch('esptool.get_default_connected_device', side_effect=AssertionError('Second session')).start()
        patch('esptool.connect_loop', side_effect=AssertionError('Reconnect')).start()
        patch('serial.Serial', side_effect=AssertionError('Real serial access')).start()

    def report(self, adapter):
        return preflight(self.package, adapter, UID, self.old_boot, self.old_app,
                         phase='recovery', active_slot=0)

    def install(self, adapter):
        report = self.report(adapter)
        write_step(self.package, adapter, report, 'recovery', self.package.sha256,
                   report['protected_md5'])

    def test_reproduces_old_cli_collision_before_flash_command(self):
        with EsptoolDevice(Port.port) as adapter:
            self.report(adapter)
            original = bytes(self.model.flash)
            # esptool's old pre-dispatch exception does not close parsed files.
            # Own that handle in this regression while preserving its parser.
            with (self.package.root/'keyvalet-m6-recovery.bin').open('rb') as binary, \
                    patch('esptool.open',return_value=binary,create=True), \
                    patch('esptool.get_port_list',return_value=[Port.port]*33), \
                    self.assertRaisesRegex(FatalError, 'Software loader is resident'):
                esptool.main(['--chip','esp32c6',
                              '--before','no_reset_no_sync','--after','no_reset_stub',
                              'write_flash','--flash_mode','keep','--flash_freq','keep',
                              '--flash_size','keep','0x10000',
                              str(self.package.root/'keyvalet-m6-recovery.bin')], esp=adapter.esp)
        self.assertEqual(self.model.begins, 0)
        self.assertEqual(self.model.blocks, 0)
        self.assertEqual(self.model.uploads, 2)  # initial stub text + data only
        self.assertEqual(bytes(self.model.flash), original)
        self.assertIn('Found 33 serial ports',self.output.getvalue())

    def test_fresh_rom_preflight_and_write_reuse_exact_session(self):
        with EsptoolDevice(Port.port) as adapter:
            port = adapter.esp._port
            self.install(adapter)
            self.assertIs(adapter.esp._port, port)
            self.assertTrue(port.is_open)
        self.assertEqual(port.closes, 1)
        self.assertEqual(self.model.begins, 1)
        self.assertEqual(self.model.blocks, 1)
        self.assertEqual(self.model.uploads, 2)
        self.assertIn('PROTECTED REGIONS OK', self.output.getvalue())
        self.assertIn('READBACK OK recovery', self.output.getvalue())
        self.detect.assert_called_once_with(port=Port.port,connect_mode='default_reset')

    def test_stub_already_resident_after_rom_sync(self):
        self.rom.sync_stub_detected = True
        with EsptoolDevice(Port.port) as adapter: self.install(adapter)
        self.assertEqual(self.model.uploads, 0)
        self.assertEqual(self.model.begins, 1)

    def test_closed_session_is_not_reopened_for_write(self):
        adapter = EsptoolDevice(Port.port)
        adapter.close()
        with self.assertRaises(InstallError):
            adapter.write(0x10000,self.package.root/'keyvalet-m6-recovery.bin')
        self.assertEqual(self.model.begins, 0)

    def test_explicit_new_session_rechecks_wrong_device(self):
        adapter = EsptoolDevice(Port.port)
        self.report(adapter)
        adapter.close()
        self.model.uid = 'keyvalet-ffffffffffff'
        self.detect.return_value = ROM(self.model)
        with EsptoolDevice(Port.port) as replacement:
            with self.assertRaisesRegex(InstallError, 'UID differs'):
                self.install(replacement)
        self.assertEqual(self.model.begins, 0)

    def test_connection_failure_has_no_write_or_retry(self):
        self.detect.side_effect = FatalError('Offline connect failure')
        with self.assertRaises(FatalError): EsptoolDevice(Port.port)
        self.detect.assert_called_once()
        self.assertEqual(self.model.begins, 0)

    def test_failed_stub_initialization_closes_port(self):
        self.model.fail_stub = True
        with self.assertRaises(FatalError): EsptoolDevice(Port.port)
        self.assertFalse(self.rom._port.is_open)
        self.assertEqual(self.rom._port.closes, 1)
        self.assertEqual(self.model.begins, 0)

    def test_unreviewed_esptool_rejected_before_connection(self):
        with patch('esptool.__version__','unreviewed'):
            with self.assertRaisesRegex(InstallError,'reviewed esptool'):
                EsptoolDevice(Port.port)
        self.detect.assert_not_called()

    def test_protected_drift_before_write_transmits_nothing(self):
        with EsptoolDevice(Port.port) as adapter:
            report = self.report(adapter)
            self.model.flash[0x790000] ^= 1
            with self.assertRaisesRegex(InstallError,'Protected replay_nvs changed'):
                write_step(self.package,adapter,report,'recovery',self.package.sha256,
                           report['protected_md5'])
        self.assertEqual(self.model.begins,0)

    def test_transmission_failures_never_reconnect_or_retry(self):
        for failure in ('before_begin','after_begin','after_data','block_timeout'):
            with self.subTest(failure=failure):
                self.model.failure = failure
                self.model.begins = self.model.blocks = 0
                self.model.flash[0x10000:0x10000+len(self.old_app)] = self.old_app
                self.detect.return_value = ROM(self.model)
                attempts = loader.WRITE_BLOCK_ATTEMPTS
                with EsptoolDevice(Port.port) as adapter:
                    with self.assertRaises((SerialException,FatalError)):
                        self.install(adapter)
                self.assertEqual(loader.WRITE_BLOCK_ATTEMPTS, attempts)
                self.assertEqual(self.model.begins, int(failure != 'before_begin'))
                self.assertEqual(self.model.blocks, int(failure in ('after_data','block_timeout')))

    def test_independent_readback_mismatch(self):
        self.model.corrupt_readback = True
        with EsptoolDevice(Port.port) as adapter:
            with self.assertRaisesRegex(InstallError,'READBACK MISMATCH'):
                self.install(adapter)
        self.assertNotIn('PROTECTED REGIONS OK',self.output.getvalue())

    def test_protected_partition_mismatch_after_write(self):
        self.model.drift = True
        with EsptoolDevice(Port.port) as adapter:
            with self.assertRaisesRegex(InstallError,'Protected journal changed'):
                self.install(adapter)
        self.assertIn('READBACK OK',self.output.getvalue())
        self.assertNotIn('PROTECTED REGIONS OK',self.output.getvalue())


if __name__ == '__main__':
    unittest.main()
