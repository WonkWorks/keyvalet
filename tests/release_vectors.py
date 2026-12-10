"""Independent stdlib-only RELEASE_DEVICE byte/digest vectors (not a signer)."""
import hashlib
import struct
import zlib

PROFILE = (
    'KEYVALET-RELEASE-PROFILE-V1\n'
    'nvs:00009000:00004000:logical:keyvalet,keyvalet_wifi,kv_maintenance,keyvalet_jrnl,keyvalet_sync,nvs.net80211\n'
    'retain:phy/cal_version,phy/cal_mac,phy/cal_data,kv_release/r0,kv_release/r1\n'
    'replay_nvs:00790000:00010000:erase-ff\n'
    'journal:00510000:00280000:erase-ff\n'
    'tls_nvs:007a0000:00010000:erase-ff-last\n'
    'preserve:bootloader,partition-table,otadata,phy_init,apps,efuses\n'
    'unknown-default-nvs-entry:reject\n'
    'completion:physical-usb-verify;adoption:new-key-new-installation-new-epoch-new-tls\n'
).encode('ascii')


def sha(data):
    return hashlib.sha256(data).digest()


def vectors(table):
    """The table is the SDK-generated 3072-byte binary for partitions.csv."""
    assert len(table) == 3072
    assert sha(table).hex() == 'ad5968bd80275039f52efe875ee6ce7d765ab27b74b79bae8406de9383c5dfad'
    images = bytearray(160)
    for offset, address, role in ((0, 0x290000, 1), (40, 0x10000, 2)):
        binary = bytearray(b'\x5a' * 4096)
        binary[32:48] = b'KVRELEASE1' + bytes((1, role, 0, 0, 0, 0))
        struct.pack_into('<II', images, offset, address, len(binary))
        images[offset+8:offset+40] = sha(binary)
    struct.pack_into('<I', images, 80, 2048)
    images[84:116] = sha(b'\x5a' * 2048)
    images[116:148] = sha(table)
    struct.pack_into('<I', images, 148, 1)
    profile_hash = sha(PROFILE)
    image_hash = sha(b'KEYVALET-RELEASE-IMAGE-SET-V1\n' + images)
    payload = b'\x11' * 32 + struct.pack('<Q', 1) + profile_hash + image_hash
    canonical = ('KEYVALET-ADMIN-V1\nkeyvalet-001122abcdef\n' +
                 '88' * 32 + '\n' + '99' * 16 + '\n1\n1\n' +
                 '11' * 16 + '\n' + '22' * 16 + '\n' + '33' * 32 + '\n' +
                 '00000000000000000000000000000002\n1800000000\n1800000060\n'
                 'RELEASE_DEVICE\n' + sha(payload).hex() + '\n').encode('ascii')
    generator = bytes.fromhex(
        '046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296'
        '4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5')
    lc = bytearray(512)
    lc[:8] = b'KVLC' + struct.pack('<HH', 2, 512)
    lc[8:30] = b'keyvalet-001122abcdef\0'
    lc[30:62], lc[62:78] = b'\x22' * 32, b'\x33' * 16
    struct.pack_into('<Q', lc, 78, 1)
    lc[86:151], lc[151:183] = generator, sha(generator)
    lc[183] = 1
    struct.pack_into('<Q', lc, 185, 1)
    lc[299:315] = b'\x44' * 16
    struct.pack_into('<I', lc, 315, 6)
    struct.pack_into('<I', lc, 508, zlib.crc32(lc[:508]))
    settings = bytearray(48)
    settings[:8] = b'KVS5' + struct.pack('<HH', 5, 48)
    struct.pack_into('<QI', settings, 8, 1, 90)
    settings[20:25] = bytes((0, 3, 15, 15, 1))
    struct.pack_into('<I', settings, 44, zlib.crc32(settings[:44]))
    body = bytearray(520)  # release record [56:576]
    body[:21] = b'keyvalet-001122abcdef'
    body[24:40] = bytes.fromhex('00000000000000000000000000000001')
    body[40:72] = b'\x11' * 32
    body[72:104] = sha(lc)
    body[104:136], body[136:152] = b'\x22' * 32, b'\x33' * 16
    body[152:184], body[184:216], body[216:248] = sha(generator), b'\x66' * 32, b'\x77' * 32
    body[248:280], body[280:312] = profile_hash, image_hash
    body[312:472], body[472:520] = images, settings
    return dict(profile=profile_hash.hex(), image_set=image_hash.hex(),
                payload=sha(payload).hex(), canonical=sha(canonical).hex(),
                receipt=sha(b'KEYVALET-RELEASE-INTENT-V1\n'+body).hex(),
                payload_hex=payload.hex(), canonical_ascii=canonical.decode('ascii'),
                image_identity_hex=images.hex(), receipt_body_hex=body.hex())


if __name__ == '__main__':
    import json
    from pathlib import Path
    import sys
    print(json.dumps(vectors(Path(sys.argv[1]).read_bytes()), indent=2))
