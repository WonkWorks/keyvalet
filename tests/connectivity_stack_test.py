#!/usr/bin/env python3
"""Selected compiler-frame budgets for the existing 2048-byte LED/READY task.

Run after an IDF v5.5.5 build with -DCMAKE_C_FLAGS=-fstack-usage.
Not a complete SDK/ROM/error-logging/interrupt bound or runtime high-water test.
"""
import argparse
from pathlib import Path
import re
import unittest

ROOT = [('port.c', 'vPortTaskWrapper'), ('connectivity_indicator.c', 'indicator_task'),
        ('readiness_service.c', 'keyvalet_readiness_service_count'), ('readiness_service.c', 'refresh')]
LOCK = [('locks.c', '_lock_acquire'), ('locks.c', 'lock_acquire_generic'),
        ('queue.c', 'xQueueSemaphoreTake'), ('port.c', 'vPortEnterCritical')]
OTA = ROOT + [('readiness_service.c', 'environment'), ('esp_ota_ops.c', 'esp_ota_get_state_partition'),
              ('esp_ota_ops.c', 'read_otadata'), ('partition_target.c', 'esp_partition_mmap'),
              ('flash_mmap.c', 'spi_flash_mmap')]
LIFECYCLE = ROOT + [('readiness.c', 'keyvalet_readiness_count'), ('readiness.c', 'keyvalet_readiness_refresh'),
                    ('lifecycle.c', 'keyvalet_lifecycle_encode'), ('lifecycle.c', 'valid'), ('lifecycle.c', 'key_valid')]
PATHS = {
    'OTA mapping / SDK mutex': OTA + [('esp_mmu_map.c', 'esp_mmu_map')] + LOCK,
    'OTA mapping / allocation to ROM boundary': OTA + [('esp_mmu_map.c', 'esp_mmu_map'),
        ('heap_caps.c', 'heap_caps_calloc'), ('heap_caps_base.c', 'heap_caps_calloc_base'),
        ('heap_caps_base.c', 'heap_caps_malloc_base'), ('heap_caps_base.c', 'heap_caps_aligned_alloc_base'),
        ('heap_caps_base.c', 'aligned_or_unaligned_alloc')],
    'lifecycle key / ECC mutex': LIFECYCLE + [('ecc_alt.c', 'mbedtls_ecp_check_pubkey'),
        ('esp_ecc.c', 'esp_ecc_point_verify'), ('esp_ecc.c', 'esp_ecc_acquire_hardware'),
        ('esp_crypto_lock.c', 'esp_crypto_ecc_lock_acquire')] + LOCK,
    'lifecycle key / SHA entry': LIFECYCLE + [('sha256.c', 'mbedtls_sha256')],
    'lifecycle record / SHA entry': ROOT + [('readiness.c', 'keyvalet_readiness_count'),
        ('readiness.c', 'keyvalet_readiness_refresh'), ('sha256.c', 'mbedtls_sha256')],
}
NEEDED = {key for chain in PATHS.values() for key in chain}
RESERVE = 512


def load_frames(build):
    frames = {}
    for path in (build / 'esp-idf').rglob('*.su'):
        for line in path.read_text().splitlines():
            fields = line.split('\t')
            if len(fields) != 3:
                continue
            source, _, _, function = fields[0].rsplit(':', 3)
            key = (Path(source).name, function)
            if key not in NEEDED:
                continue
            value = (int(fields[1]), fields[2])
            if key in frames and frames[key] != value:
                raise ValueError(f'ambiguous compiler evidence: {key}')
            frames[key] = value
    return frames


def evaluate(frames, budget):
    if budget != 2048:
        raise ValueError('connectivity task allocation must remain 2048 bytes')
    def frame(key):
        if key not in frames or frames[key][1] != 'static':
            raise ValueError(f'missing/non-static compiler frame: {key}')
        return frames[key][0]
    totals = {name: sum(frame(key) for key in chain) for name, chain in PATHS.items()}
    for function in ('environment', 'keyvalet_readiness_service_count'):
        if frame(('readiness_service.c', function)) > 64:
            raise ValueError(f'{function}: shared poll scratch returned to the task stack')
    for name, total in totals.items():
        if total + RESERVE > budget:
            raise ValueError(f'{name}: {total} bytes leaves less than {RESERVE} reserve')
    return totals


class Regression(unittest.TestCase):
    def setUp(self):
        self.frames = {key: (16, 'static') for key in NEEDED}

    def test_small_frames(self):
        self.assertTrue(evaluate(self.frames, 2048))

    def test_dev1_frames_rejected(self):
        for function, size in [('environment', 1072), ('keyvalet_readiness_service_count', 368)]:
            frames = self.frames.copy()
            frames[('readiness_service.c', function)] = (size, 'static')
            with self.subTest(function=function), self.assertRaises(ValueError):
                evaluate(frames, 2048)

    def test_nested_growth_rejected(self):
        self.frames[('esp_mmu_map.c', 'esp_mmu_map')] = (1536, 'static')
        with self.assertRaises(ValueError):
            evaluate(self.frames, 2048)

    def test_missing_and_dynamic_frames_rejected(self):
        key = ROOT[0]
        for value in (None, (16, 'dynamic')):
            frames = self.frames.copy()
            if value is None:
                del frames[key]
            else:
                frames[key] = value
            with self.assertRaises(ValueError):
                evaluate(frames, 2048)

    def test_stack_increase_rejected(self):
        with self.assertRaises(ValueError):
            evaluate(self.frames, 4096)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--build', type=Path)
    group.add_argument('--self-test', action='store_true')
    args = parser.parse_args()
    if args.self_test:
        unittest.main(argv=['connectivity_stack_test'])
        return
    source = Path(__file__).resolve().parents[1] / 'main/connectivity_indicator.c'
    match = re.search(r'xTaskCreate\(indicator_task,\s*"connectivity_led",\s*(\d+)', source.read_text())
    if not match:
        parser.error('missing reviewed connectivity task allocation')
    try:
        totals = evaluate(load_frames(args.build), int(match[1]))
    except ValueError as error:
        parser.error(str(error))
    for name, total in totals.items():
        print(f'{name}: {total} bytes; {2048-total} bytes uncounted headroom')
    print('PASS selected connectivity compiler-frame budgets; unchanged task 2048; reserve >= 512')
    print('LIMIT: SDK/ROM tails, error logging, interrupts and runtime high-water remain unqualified.')


if __name__ == '__main__':
    main()
