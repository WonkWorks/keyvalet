#!/usr/bin/env python3
"""M6 factory USB codec. CLI is read-only; enrollment functions never sign."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import struct
from m6_bootstrap_usb import UsbDevice
from kv_test import open_serial
from package_factory import load_package

def hex_bytes(value, count):
    if not isinstance(value,str) or not re.fullmatch('[0-9a-f]{'+str(count*2)+'}',value) or int(value,16)==0:
        raise ValueError('Expected nonzero canonical lowercase hex')
    return bytes.fromhex(value)

def request(package, uid, installation, public_key, authority, spki, leaf, epoch, transition):
    metadata=load_package(package)
    if not re.fullmatch(r'keyvalet-[0-9a-f]{12}',uid): raise ValueError('Full hardware UID required')
    point=hex_bytes(public_key,65)
    if point[0]!=4 or hashlib.sha256(point).hexdigest()!=authority: raise ValueError('Candidate fingerprint differs')
    files=metadata['files']; images=['keyvalet-m6-normal.bin','keyvalet-m6-recovery.bin','bootloader-m6-rollback.bin']
    result=(b'\x01\x01'+uid.encode()+hex_bytes(installation,32)+point+hex_bytes(authority,32)
            +hashlib.sha256((package/'release.json').read_bytes()).digest()
            +b''.join(bytes.fromhex(files[n]['sha256']) for n in images+['partition-table.bin'])
            +struct.pack('<III',*(files[n]['bytes'] for n in images))
            +hex_bytes(spki,32)+hex_bytes(leaf,32)+hex_bytes(epoch,16)+hex_bytes(transition,16))
    if len(result)!=420: raise ValueError('Invalid request length')
    return result

def canonical(request_bytes, boot, nonce):
    if len(request_bytes)!=420 or request_bytes[:2]!=b'\x01\x01': raise ValueError('FRESH request required; RELEASED reserved')
    hex_bytes(boot,16);hex_bytes(nonce,32)
    return f'KEYVALET-FRESH-ENROLL-V1\nFRESH\n{request_bytes.hex()}\n{boot}\n{nonce}\n'

class Device(UsbDevice):
    def __init__(self, fd): super().__init__(fd,0x85)

    def status(self, nonce=None):
        nonce=nonce or secrets.token_bytes(32)
        if len(nonce)!=32 or not any(nonce): raise ValueError('Nonzero status nonce required')
        header=self.rpc(b'\0'+nonce)
        if len(header)!=3 or header[0]!='FACTORY-USB-V1' or not header[1].isdigit(): raise ValueError('Invalid factory status header')
        total=int(header[1]);hex_bytes(header[2],32)
        if not 0<total<1536: raise ValueError('Unbounded status')
        data=bytearray()
        while len(data)<total:
            count=min(100,total-len(data));reply=self.rpc(b'\x04'+struct.pack('<HB',len(data),count))
            if len(reply)!=1 or not re.fullmatch('[0-9a-f]{'+str(2*count)+'}',reply[0]): raise ValueError('Invalid status chunk')
            data.extend(bytes.fromhex(reply[0]))
        if hashlib.sha256(data).hexdigest()!=header[2]: raise ValueError('Status changed/corrupt')
        def unique(pairs):
            result={}
            for key,value in pairs:
                if key in result: raise ValueError('Duplicate status field')
                result[key]=value
            return result
        result=json.loads(data,object_pairs_hook=unique)
        if result.get('protocol')!='FACTORY-USB-V1' or result.get('nonce')!=nonce.hex(): raise ValueError('Status nonce/protocol differs')
        return result

    def begin(self, request_bytes):
        if len(request_bytes)!=420: raise ValueError('Exact request required')
        if self.rpc(b'\x01'+struct.pack('<H',420)+hashlib.sha256(request_bytes).digest())!=['OK']: raise ValueError('Begin rejected')
        for at in range(0,420,220):
            if self.rpc(b'\x02'+struct.pack('<H',at)+request_bytes[at:at+220])!=['OK']: raise ValueError('Request upload rejected')
        result=self.rpc(b'\x03')
        if len(result)!=5 or result[0]!='CHALLENGE' or result[3:]!=['60','FIVE_SECOND_RELEASE_BEFORE_TEN_REQUIRED']:
            raise ValueError('Invalid enrollment challenge')
        return canonical(request_bytes,result[2],result[1])

    def submit(self, signature):
        # No automatic retry. A missing reply requires reboot/reconciliation.
        return self.rpc(b'\x05'+hex_bytes(signature,64))

def verify_startup(status, metadata, uid, trust='FRESH'):
    expected=metadata['files']['keyvalet-m6-normal.bin']
    if not (status.get('uid')==uid and status.get('variant')=='normal' and status.get('offset')==0x290000
            and status.get('image_sha256')==expected['sha256'] and status.get('image_bytes')==expected['bytes']
            and status.get('image_verified') is True and status.get('boot_health') is True
            and type(status.get('ota_state')) is int and status['ota_state']==2 and status.get('trust')==trust
            and status.get('enabled') is False
            and status.get('actuation_inhibited') is metadata.get('actuation_inhibited',True)
            and status.get('reboot_required') is False): raise ValueError('Factory startup evidence differs; STOP')
    hex_bytes(status['boot'],16)
    return status

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--package',type=Path,required=True);p.add_argument('--manifest-sha256',required=True)
    p.add_argument('--port',required=True);p.add_argument('--uid',required=True)
    a=p.parse_args()
    if hashlib.sha256((a.package/'release.json').read_bytes()).hexdigest()!=a.manifest_sha256: p.error('Unapproved release metadata')
    metadata=load_package(a.package);fd=open_serial(a.port)
    try: result=verify_startup(Device(fd).status(),metadata,a.uid)
    finally: os.close(fd)
    print(json.dumps(result,sort_keys=True));print('FACTORY STARTUP OK: read-only USB evidence; not an authenticated network receipt')
