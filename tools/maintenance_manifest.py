"""Canonical OTA compatibility metadata; no download, authorization or flashing."""
import hashlib
import re
import struct

def capability(recovery):
    data=bytearray(64)
    data[:8]=b'KVM6CAP1'
    data[8:18]=bytes([2 if recovery else 1,0,2,5,1,2,1,1,13,6])
    data[18:24]=b'v5.5.5'
    data[24:28]=bytes([0x42,2,2,1])
    return bytes(data)

def manifest(image,recovery,release_id,partition_sha256):
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,63}',release_id) or release_id.lower()=='latest':
        raise ValueError('Explicit immutable release ID required')
    if not image or len(image)>0x280000 or image.count(capability(recovery))!=1:
        raise ValueError('Missing/ambiguous compatible reader/non-actuation declaration')
    result=bytearray(384)
    result[:8]=b'KVM6OTA1'
    struct.pack_into('<HH',result,8,1,384)
    result[12]=2 if recovery else 1
    result[13:20]=bytes([2,5,1,2,1,1,6])
    struct.pack_into('<H',result,20,13)
    struct.pack_into('<I',result,24,len(image))
    for offset,text in [(28,release_id),(92,'0.6.0-m6-'+('recovery' if recovery else 'normal')),(124,'v5.5.5'),(156,'keyvalet-v0.4.2')]:
        value=text.encode('ascii');result[offset:offset+len(value)]=value
    result[188:220]=hashlib.sha256(image).digest()
    result[220:252]=bytes.fromhex(partition_sha256)
    result[252:284]=hashlib.sha256(capability(recovery)).digest()
    result[284:316]=hashlib.sha256(capability(not recovery)).digest()
    result[316:348]=hashlib.sha256(capability(True)).digest()
    return bytes(result)
