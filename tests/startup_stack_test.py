#!/usr/bin/env python3
"""Check GCC -fstack-usage evidence from an ESP-IDF Normal/Recovery build.

Reproduce with -DCMAKE_C_FLAGS=-fstack-usage, then:
  python tests/startup_stack_test.py --build /tmp/keyvalet-dev3-normal
  python tests/startup_stack_test.py --self-test

These are conservative sums of compiler frames along selected startup paths,
not a complete SDK call-graph bound or a runtime high-water measurement. ROM,
assembly, virtual/indirect calls, interrupts and deeper SDK frames are excluded.
The mandatory reserve is headroom for further qualification, not their bound.
"""
import argparse
from pathlib import Path
import re
import unittest


# Each entry names its translation unit as well as its function: common static
# names such as 'valid' and 'images' must not silently select another function.
ROOT = [('app_startup.c', 'main_task'), ('app_main.c', 'app_main')]
INIT = [('release_device.c', 'keyvalet_release_init')]
ADOPT = [('release_device.c', 'keyvalet_release_finish_adoption')]
DECODE = [('lifecycle.c', n) for n in ('keyvalet_lifecycle_decode', 'valid', 'key_valid')]
PATHS = {
    'absent control / UID': ROOT + INIT + [('release_device.c', 'identity')],
    'record validation': ROOT + INIT + [('release_record.c', n) for n in
        ('keyvalet_release_choose', 'keyvalet_release_record_valid')] + DECODE,
    'paired lifecycle': ROOT + INIT + [('lifecycle.c', 'keyvalet_lifecycle_read')] + DECODE,
    'retained image hash': ROOT + INIT + [('release_device.c', n) for n in
        ('images_unchanged', 'images', 'flash_hash')] + [('esp_flash_api.c', 'esp_flash_read')],
    'clean image verification': ROOT + INIT + [('release_device.c', n) for n in
        ('verify_clean', 'images_unchanged', 'images')] +
        [('esp_image_format.c', n) for n in
         ('esp_image_verify', 'image_load', 'process_segments', 'process_segment', 'process_segment_data')],
    'ordinary security restore': ROOT + [('security.c', n) for n in
        ('keyvalet_security_init', 'load_state')] + [('lifecycle.c', 'keyvalet_lifecycle_read')] + DECODE,
    'maintenance pair restore': ROOT + [('web_server.c', 'keyvalet_web_server_init'),
        ('admin_service.c', 'keyvalet_admin_service_init')] + [('maintenance.c', n) for n in
        ('keyvalet_maintenance_init', 'pair_init', 'pair_read', 'pair_valid', 'hash')] +
        [('sha256.c', 'mbedtls_sha256')],
    'adoption image hash': ROOT + ADOPT + [('release_device.c', n) for n in
        ('images_unchanged', 'images', 'flash_hash')] + [('esp_flash_api.c', 'esp_flash_read')],
    'adoption record validation': ROOT + ADOPT + [('release_device.c', n) for n in
        ('advance', 'save')] + [('release_record.c', 'keyvalet_release_record_valid')] + DECODE,
    'adoption mirror write': ROOT + ADOPT + [('release_device.c', n) for n in
        ('advance', 'save', 'write_record')],
}
RESERVE = 512


def load_frames(build):
    frames = {}
    needed = {key for chain in PATHS.values() for key in chain}
    # Exclude the separate bootloader build; it has different compiler options.
    for path in (build / 'esp-idf').rglob('*.su'):
        for line in path.read_text().splitlines():
            fields = line.split('\t')
            if len(fields) != 3:
                continue
            source, _, _, name = fields[0].rsplit(':', 3)
            key = (Path(source).name, name)
            if key not in needed:
                continue
            value = (int(fields[1]), fields[2])
            if key in frames and frames[key] != value:
                raise ValueError(f'ambiguous stack evidence: {key}')
            frames[key] = value
    return frames


def evaluate(frames, budget):
    def frame(key):
        if key not in frames:
            raise ValueError(f'missing compiler evidence: {key}')
        size, kind = frames[key]
        if kind != 'static':
            raise ValueError(f'non-static stack usage: {key}: {kind}')
        return size

    # Prevent solving the regression by quietly increasing the stack budget.
    if budget != 4096:
        raise ValueError(f'expected unchanged effective main stack 4096, got {budget}')
    for name in ('keyvalet_release_init', 'keyvalet_release_finish_adoption', 'advance', 'write_record'):
        if frame(('release_device.c', name)) > 128:
            raise ValueError(f'{name}: release scratch returned to the main stack')
    totals = {name: sum(frame(key) for key in chain) for name, chain in PATHS.items()}
    for name, total in totals.items():
        if total + RESERVE > budget:
            raise ValueError(f'{name}: {total} bytes leaves less than {RESERVE} reserve')
    return totals


class RegressionTests(unittest.TestCase):
    def setUp(self):
        self.frames = {key: (16, 'static') for chain in PATHS.values() for key in chain}

    def test_small_frames(self):
        self.assertTrue(evaluate(self.frames, 4096))

    def test_dev2_frame_rejected(self):
        self.frames[('release_device.c', 'keyvalet_release_init')] = (3952, 'static')
        with self.assertRaises(ValueError):
            evaluate(self.frames, 4096)

    def test_nested_growth_rejected(self):
        self.frames[('release_device.c', 'flash_hash')] = (3700, 'static')
        with self.assertRaises(ValueError):
            evaluate(self.frames, 4096)

    def test_old_adoption_frames_rejected(self):
        for name, size in (('keyvalet_release_finish_adoption', 864), ('advance', 1552), ('write_record', 1584)):
            with self.subTest(name=name):
                original = self.frames[('release_device.c', name)]
                self.frames[('release_device.c', name)] = (size, 'static')
                with self.assertRaises(ValueError):
                    evaluate(self.frames, 4096)
                self.frames[('release_device.c', name)] = original

    def test_missing_or_dynamic_evidence_rejected(self):
        key = ('lifecycle.c', 'key_valid')
        for value in (None, (16, 'dynamic,bounded')):
            with self.subTest(value=value):
                self.frames.pop(key, None)
                if value:
                    self.frames[key] = value
                with self.assertRaises(ValueError):
                    evaluate(self.frames, 4096)

    def test_stack_increase_rejected(self):
        with self.assertRaises(ValueError):
            evaluate(self.frames, 8192)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--build', type=Path)
    group.add_argument('--self-test', action='store_true')
    args = parser.parse_args()
    if args.self_test:
        unittest.main(argv=['startup_stack_test'], exit=True)
    config = (args.build / 'config/sdkconfig.h').read_text()
    configured = re.search(r'^#define CONFIG_ESP_MAIN_TASK_STACK_SIZE (\d+)$', config, re.M)
    if not configured:
        parser.error('missing main stack configuration')
    # esp_task.h adds 512 unless nano formatting is selected in this pinned IDF.
    extra = 0 if re.search(r'^#define CONFIG_NEWLIB_NANO_FORMAT 1$', config, re.M) else 512
    budget = int(configured[1]) + extra
    try:
        frames = load_frames(args.build)
        totals = evaluate(frames, budget)
    except ValueError as error:
        parser.error(str(error))
    for source, name in ROOT + INIT + ADOPT + [('release_device.c', n) for n in ('advance', 'write_record')]:
        print(f'{source}:{name}: {frames[(source, name)][0]} bytes')
    for name, total in totals.items():
        print(f'{name}: {total} bytes; {budget-total} bytes uncounted headroom')
    print(f'PASS selected compiler-frame budgets; reserve >= {RESERVE}; effective main stack {budget}')
    print('LIMIT: deeper SDK/ROM/indirect/interrupt usage is not bounded; no runtime high-water claim.')


if __name__ == '__main__':
    main()
