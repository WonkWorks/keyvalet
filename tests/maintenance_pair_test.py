"""Deterministic public pair codec vectors/rejections; never signs or opens I/O."""
import hashlib
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import maintenance_pair as pair
from maintenance_manifest import capability, manifest

PARTITION = 'ad5968bd80275039f52efe875ee6ce7d765ab27b74b79bae8406de9383c5dfad'


class Pair(unittest.TestCase):
    def setUp(self):
        self.images = [capability(rec)+pair.capability(rec)+bytes(64) for rec in (False, True)]
        self.manifests = [manifest(image, rec, 'keyvalet-v0.7.0-dev2-test', PARTITION)
                          for rec, image in zip((False, True), self.images)]

    def test_independent_layout(self):
        actual = pair.metadata(*self.images, *self.manifests)
        expected = b''.join(struct.pack('<I', len(image))+hashlib.sha256(image).digest()+
                            hashlib.sha256(m).digest() for image, m in zip(self.images, self.manifests))
        expected += b'keyvalet-v0.7.0-dev2-test'.ljust(64, b'\0')
        self.assertEqual(actual, expected)
        self.assertEqual(pair.digest(actual), hashlib.sha256(b'KEYVALET-OTA-PAIR-V1\n'+expected).digest())
        payload = pair.begin_payload(bytes([1])*32, 7, bytes([2])*16, actual)
        self.assertEqual(len(payload), 256)
        self.assertEqual(payload[56:], expected)
        artifact = pair.artifact(*self.images, *self.manifests)
        self.assertEqual(bytes.fromhex(artifact['metadata_hex']), expected)
        self.assertEqual(artifact['pair_sha256'], pair.digest(expected).hex())
        self.assertEqual(artifact['release_id'], 'keyvalet-v0.7.0-dev2-test')
        for index, role in enumerate(('normal', 'recovery')):
            item = artifact['artifacts'][role]
            self.assertEqual(item['file'], f'keyvalet-m6-{role}.bin')
            self.assertEqual(item['bytes'], len(self.images[index]))
            self.assertEqual(item['sha256'], hashlib.sha256(self.images[index]).hexdigest())
            self.assertEqual(item['manifest'], f'{role}.ota.manifest')
            self.assertEqual(item['manifest_sha256'], hashlib.sha256(self.manifests[index]).hexdigest())
            self.assertEqual(item['capability_hex'], pair.capability(bool(index)).hex())
        self.assertEqual([s['action'] for s in artifact['sequence'] if 'action' in s],
                         [10, 11, 12, 17, 18, 19, 20, 21])
        self.assertFalse(artifact['release_eligible_without_boot_verification'])
        self.assertTrue(artifact['compatibility']['incomplete_pair_blocks_release_device'])
        self.assertFalse(artifact['compatibility']['two_bootable_images_guaranteed_during_writes'])

    def test_corruption_and_mixed_images(self):
        for index in range(2):
            images = list(self.images);images[index] = images[index][:-1]+b'!'
            with self.assertRaises(ValueError):pair.metadata(*images, *self.manifests)
            images = list(self.images);images[index] += pair.capability(bool(index))
            with self.assertRaises(ValueError):pair.metadata(*images, *self.manifests)
        with self.assertRaises(ValueError):pair.metadata(*reversed(self.images), *self.manifests)
        manifests = list(self.manifests);manifests[1] = manifest(self.images[1], True, 'other-release', PARTITION)
        with self.assertRaises(ValueError):pair.metadata(*self.images, *manifests)
        for byte in (8, 12, 24, 92, 188, 220, 252, 348):
            manifests = list(self.manifests);m = bytearray(manifests[0]);m[byte] ^= 1;manifests[0] = bytes(m)
            with self.assertRaises(ValueError):pair.metadata(*self.images, *manifests)

    def test_status_presence(self):
        raw = bytearray(1024);raw[:8] = b'KVMSTAT2';raw[8] = 3;raw[853] = 1;raw[756:788] = pair.capability(False)
        self.assertFalse(pair.decode_status(raw)['present'])
        for at in (8, 9, 11, 240, 756, 852, 855, 1023):
            bad = bytearray(raw);bad[at] ^= 1
            with self.subTest(at=at),self.assertRaises(ValueError):pair.decode_status(bad)

    def test_operational_reader_roles(self):
        self.assertEqual(capability(False)[8:10],bytes([1,1]))
        self.assertEqual(capability(True)[8:10],bytes([2,0]))
        self.assertEqual(capability(False)[25],3)
        self.assertEqual(capability(True)[25],3)
        for rec in (False,True):
            wrong=bytearray(capability(rec));wrong[9]^=1
            image=b'future-approved-image'+bytes(wrong)+pair.capability(rec)
            with self.assertRaises(ValueError):manifest(image,rec,'keyvalet-v0.8.0-test',PARTITION)
            image=capability(rec)+capability(rec,False)*2
            with self.assertRaises(ValueError):manifest(image,rec,'ambiguous-reader',PARTITION)
        # Historical decoding is explicit and never relabels old Normal capable.
        old=[b'old'+capability(rec,False)+pair.capability(rec) for rec in (False,True)]
        old_manifests=[manifest(image,rec,'old-approved',PARTITION) for rec,image in zip((False,True),old)]
        self.assertEqual(len(pair.metadata(*old,*old_manifests)),200)
        with self.assertRaises(ValueError):pair.metadata(self.images[0],old[1],self.manifests[0],old_manifests[1])


if __name__ == '__main__':
    unittest.main()
