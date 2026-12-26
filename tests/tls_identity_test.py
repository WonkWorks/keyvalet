#!/usr/bin/env python3
"""Actual mbedTLS/key/CSR/chain and firmware NVS/USB fault tests. Offline only."""
import argparse
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import time
from host_dependencies import build_directory, libraries

ROOT = Path(__file__).resolve().parents[1]


def run(*args):
    return subprocess.check_output(args, stderr=subprocess.STDOUT)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mbedtls-build", type=Path, default=build_directory())
    args = parser.parse_args()
    libraries('mbedx509', 'mbedcrypto', directory=args.mbedtls_build)
    if not os.environ.get("IDF_PATH"):
        parser.error("Set IDF_PATH to the ESP-IDF checkout (source its export.sh).")
    IDF = Path(os.environ["IDF_PATH"])
    MBED = IDF / "components/mbedtls/mbedtls"
    for required in (IDF / "components/json/cJSON/cJSON.c",
                     IDF / "components/json/cJSON/cJSON.h", MBED / "include/mbedtls/x509.h"):
        if not required.is_file():
            parser.error(f"Missing SDK dependency: {required}; check IDF_PATH and SDK submodules.")
    for library in ("libmbedx509.a", "libmbedcrypto.a"):
        if not (args.mbedtls_build / "library" / library).is_file():
            parser.error(f"Missing host mbedTLS library: {library}; pass --mbedtls-build pointing to a host PIC build of the SDK's mbedTLS.")
    for executable in ("cc", "openssl"):
        if not shutil.which(executable):
            parser.error(f"Missing host dependency: {executable} must be on PATH.")
    with tempfile.TemporaryDirectory(prefix="keyvalet-tls-test-") as temporary:
        tmp = Path(temporary)
        web = (ROOT / 'main/web_server.c').read_text()
        def section(start, end):
            return web[web.index(start):web.index(end, web.index(start))]
        (tmp / 'batch_handler.h').write_text(
            section('static const char *json_string(', 'static esp_err_t ws_send_json(')
            + section('static bool add_journal_record_json(', 'static esp_err_t handle_journal_ack(')
              .rsplit('#ifndef CONFIG_KEYVALET_FOUNDATION', 1)[0])
        shared = tmp / "firmware.so"
        subprocess.run(["cc", "-shared", "-fPIC", "-D_GNU_SOURCE", "-std=c11", "-Wall", "-Wextra", "-Werror",
            "-Wno-sign-compare", "-DCONFIG_KEYVALET_FOUNDATION=1", "-I" + str(tmp),
            "-I" + str(ROOT / "tests/host_stubs"), "-I" + str(ROOT / "main"),
            "-I" + str(MBED / "include"), "-I" + str(IDF / "components/json/cJSON"),
            str(ROOT / "tests/tls_identity_test.c"), str(ROOT / "tests/event_log_stub.c"), str(ROOT / "main/tls_material.c"),
            *[str(ROOT / 'main' / (name + '.c')) for name in
              ('journal_format', 'journal_history', 'replay_record', 'replay_window', 'protocol_json')],
            str(IDF / "components/json/cJSON/cJSON.c"),
            str(args.mbedtls_build / "library/libmbedx509.a"), str(args.mbedtls_build / "library/libmbedcrypto.a"),
            "-lpthread", "-lm", "-o", str(shared)], check=True)
        fw = C.CDLL(str(shared))
        fw.test_usb.restype = C.c_char_p
        fw.test_usb.argtypes = [C.c_char_p, C.c_size_t]
        fw.keyvalet_tls_device_uid.restype = C.c_char_p
        fw.test_clock.argtypes = [C.c_int64, C.c_int]
        fw.test_micros.argtypes = [C.c_int64]
        fw.keyvalet_tls_install.argtypes = [C.c_char_p, C.c_size_t]
        fw.keyvalet_tls_allowed_origin.argtypes = [C.c_char_p]
        fw.keyvalet_tls_allowed_origin.restype = C.c_char_p
        fw.test_clock(int(time.time()), 1)
        fw.test_reset()
        assert fw.keyvalet_tls_device_uid() == b"keyvalet-000102030405"
        host = b"kv-test.devices.example.com"

        def usb(body):
            value = fw.test_usb(body, len(body))
            return json.loads(value) if value else None

        def public(candidate=True):
            csr, key = C.create_string_buffer(2048), C.create_string_buffer(131)
            assert fw.test_export(candidate, csr, key) == 0
            return csr.value, key.value

        ca = tmp / "ca.pem"
        run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", str(tmp / "ca.key"), "-out", str(ca), "-days", "90", "-subj", "/CN=Host test CA",
            "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        run("openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", str(tmp / "issuer.key"), "-out", str(tmp / "issuer.csr"), "-subj", "/CN=Host test intermediate")
        (tmp / "issuer.extensions").write_text("basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n")
        run("openssl", "x509", "-req", "-in", str(tmp / "issuer.csr"), "-CA", str(ca),
            "-CAkey", str(tmp / "ca.key"), "-set_serial", "77", "-days", "80",
            "-extfile", str(tmp / "issuer.extensions"), "-out", str(tmp / "issuer.pem"))

        def certificate(csr, san="DNS:kv-test.devices.example.com", eku="serverAuth", days=30):
            (tmp / "device.csr").write_bytes(csr)
            (tmp / "extensions").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                f"extendedKeyUsage={eku}\nsubjectAltName={san}\n")
            run("openssl", "x509", "-req", "-in", str(tmp / "device.csr"), "-CA", str(tmp / "issuer.pem"),
                "-CAkey", str(tmp / "issuer.key"), "-set_serial", "123", "-days", str(days),
                "-extfile", str(tmp / "extensions"), "-out", str(tmp / "device.pem"))
            fw.test_clock(int(time.time()) + 5, 1)
            # Like public-CA delivery: include the intermediate, not the root.
            return (tmp / "device.pem").read_bytes() + (tmp / "issuer.pem").read_bytes()

        def install(chain):
            return fw.keyvalet_tls_install(chain, len(chain))

        assert not fw.test_ready()
        fw.test_network(0)
        assert fw.test_prepare(host, 0) != 0
        fw.test_network(1)
        assert fw.test_prepare(host, 0) == 0
        csr, original_key = public()
        assert len(original_key) == 130 and original_key.startswith(b"04")
        (tmp / "device.csr").write_bytes(csr)
        assert b"Certificate request self-signature verify OK" in run("openssl", "req", "-verify", "-noout", "-in", str(tmp / "device.csr"))
        text = run("openssl", "req", "-text", "-noout", "-in", str(tmp / "device.csr"))
        assert b"DNS:" + host in text
        assert fw.test_reboot() == 0 and public()[1] == original_key
        good = certificate(csr)
        assert install(good + b"unparsed trailing data") != 0
        assert install(good + b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n") != 0
        tampered = bytearray(good)
        location = tampered.index(b"-----END CERTIFICATE-----") - 5
        tampered[location] = ord("A") if tampered[location] != ord("A") else ord("B")
        assert install(bytes(tampered)) != 0
        for san in ("DNS:wrong.example.com", "DNS:*.devices.example.com", "DNS:kv-test.devices.example.com,DNS:other.example.com"):
            assert install(certificate(csr, san)) != 0
        assert install(certificate(csr, eku="clientAuth")) != 0
        assert install(b"not a certificate") != 0
        assert install(good + b"\0") != 0
        assert install(b"a" * 6145) != 0
        fw.test_clock(int(time.time()), 0)
        assert install(good) != 0
        fw.test_clock(int(time.time()) - 86400, 1)
        assert install(good) != 0
        fw.test_clock(int(time.time()) + 31 * 86400, 1)
        assert install(good) != 0
        fw.test_clock(int(time.time()), 1)
        assert install(good) == 0 and not fw.test_ready()
        fw.test_clock(int(time.time()), 0)
        assert fw.keyvalet_tls_activate() != 0
        fw.test_clock(int(time.time()) + 5, 1)
        assert fw.keyvalet_tls_activate() == 0 and fw.test_ready()
        first_generation = fw.test_generation()
        # Schema-1 credential slots (including key/chain), generation and selector
        # survive the same unchanged reader without a migration or NVS write.
        assert fw.test_identity_preserved() == 1
        # Independent public fingerprint definitions, never the credential-slot
        # digest (which includes private key bytes). Ordered u32be DER lengths.
        import base64
        import re
        ders=[base64.b64decode(block) for block in re.findall(
            rb'-----BEGIN CERTIFICATE-----\s*(.*?)\s*-----END CERTIFICATE-----',good,re.S)]
        spki=run('openssl','req','-in',str(tmp/'device.csr'),'-pubkey','-noout')
        (tmp/'public.pem').write_bytes(spki)
        public_der=run('openssl','pkey','-pubin','-in',str(tmp/'public.pem'),'-outform','DER')
        expected=[hashlib.sha256(public_der).digest(),hashlib.sha256(ders[0]).digest(),
                  hashlib.sha256(b''.join(struct.pack('>I',len(der))+der for der in ders)).digest()]
        for kind,pin in enumerate(expected):
            actual=C.create_string_buffer(32)
            assert fw.test_fingerprint(kind,actual)==0 and actual.raw==pin
        # Real commissioned-identity adapter signs only its restricted receipt
        # domain. Independently verify r||s using OpenSSL and the public SPKI.
        fw.keyvalet_tls_state_receipt.argtypes=[C.c_char_p,C.c_char_p,C.c_char_p,C.c_void_p,C.c_void_p]
        nonce,operation,digest=b'11'*32,b'22'*16,b'33'*32
        signature=C.create_string_buffer(129);pin=C.create_string_buffer(expected[0])
        assert fw.keyvalet_tls_state_receipt(nonce,operation,digest,pin,signature)==0
        raw=bytes.fromhex(signature.value.decode())
        def integer(value):
            value=value.lstrip(b'\0') or b'\0'
            if value[0]&128:value=b'\0'+value
            return b'\x02'+bytes([len(value)])+value
        pair=integer(raw[:32])+integer(raw[32:])
        (tmp/'receipt.sig').write_bytes(b'\x30'+bytes([len(pair)])+pair)
        message=b'KEYVALET-STATE-RECEIPT-V1\n'+fw.keyvalet_tls_device_uid()+b'\n'+nonce+b'\n'+operation+b'\n'+digest+b'\n'
        def verifies(data):
            return subprocess.run(['openssl','dgst','-sha256','-verify',str(tmp/'public.pem'),'-signature',str(tmp/'receipt.sig')],input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE).returncode==0
        assert verifies(message)
        for original in (nonce,operation,digest,fw.keyvalet_tls_device_uid(),b'KEYVALET-STATE-RECEIPT-V1'):
            assert not verifies(message.replace(original,b'X'+original[1:],1))
        assert fw.keyvalet_tls_state_receipt(nonce,operation,digest,C.create_string_buffer(bytes(32)),signature)!=0
        fw.test_batch.argtypes = [C.c_char_p]
        fw.test_batch.restype = C.c_char_p
        request = dict(type='journal_get', protocol_version=2, request_id='ab'*16,
                       journal_epoch='12'*16, from_sequence='9007199254740993', limit=8)
        def read(**fields):
            response = fw.test_batch(json.dumps(dict(request, **fields)).encode())
            return json.loads(response) if response else None

        def canonical(batch):
            gap = batch['gap']
            lines = ['KEYVALET-JOURNAL-BATCH-V1', batch['device_uid'], batch['journal_epoch'],
                     batch['request_id'],
                     f"{batch['requested_from_sequence']} {batch['requested_limit']} {batch['next_sequence']} "
                     f"{batch['returned_count']} {int(batch['more'])}",
                     f"{batch['oldest_available_sequence']} {batch['latest_available_sequence']} "
                     f"{batch['highest_produced_sequence']}",
                     f"{int(gap['exists'])} {gap['start_sequence']} {gap['end_sequence']}"]
            for record in batch['records']:
                lines.append(' '.join(str(record[k]) for k in
                    ('sequence','event_schema_version','event_id','event','uptime_ms')) +
                    f" {json.dumps(record['utc_s'])} {record['flags']} {record['detail']} {record['metadata_hex']}")
            return ('\n'.join(lines)+'\n').encode()

        def verify_batch(batch):
            raw = bytes.fromhex(batch['batch_signature'])
            assert len(raw) == 64
            pair = integer(raw[:32])+integer(raw[32:])
            (tmp/'receipt.sig').write_bytes(b'\x30'+bytes([len(pair)])+pair)
            assert verifies(canonical(batch)) and not verifies(message)

        batch = read()
        assert batch['returned_count']==8 and batch['requested_limit']==8
        assert batch['records'][0]['uptime_ms']==str(2**64-1)
        assert batch['records'][0]['utc_s'] is None and batch['records'][1]['utc_s']==1800000000
        verify_batch(batch)
        repeated = read()
        assert canonical(repeated)==canonical(batch)
        verify_batch(repeated)
        for obj in (batch, batch['gap'], batch['records'][0], batch['records'][1]):
            for field, value in obj.items():
                if field in ('type','protocol_version','device_id','records','gap','batch_signature'):
                    continue
                obj[field] = not value if isinstance(value,bool) else '0' if value is None else str(value)+'1'
                assert not verifies(canonical(batch)), field
                obj[field] = value
        batch['records'].reverse()
        assert not verifies(canonical(batch))
        gap = read(from_sequence=1,limit=1)
        assert gap['gap']['exists'] and not gap['records'] and gap['more']
        verify_batch(gap)
        assert not verifies(canonical(gap).replace(b'1 9007199254740992\n',b'1 9007199254740991\n'))
        tail = read(from_sequence='9007199254741001')
        assert not tail['records'] and not tail['more'] and not tail['gap']['exists']
        verify_batch(tail)
        verify_batch(read(limit=1,request_id='cd'*16))
        for invalid in (dict(request_id='x'),dict(journal_epoch='00'*16),dict(limit=9),
                        dict(from_sequence='01'),dict(from_sequence=2**53),dict(from_sequence='9007199254741002'),
                        dict(records='forged'),dict(batch_signature='forged')):
            assert read(**invalid) is None
        fw.test_network(0)
        assert read() is None
        fw.test_network(1)
        assert fw.test_identity_preserved()==1
        verify_batch(read())
        print('PASS signed journal batches, repeat, gap, tail, reboot, tampering and fail-closed signing')
        assert fw.test_identity_preserved()==1
        assert fw.test_reboot() == 0 and fw.test_ready() and public(False)[1] == original_key
        for origin in (None, b"null", b"https://evil.example.com", b"https://staff.example.com.evil", b"http://staff.example.com"):
            assert not fw.keyvalet_tls_allowed_origin(origin)
        assert fw.keyvalet_tls_allowed_origin(b"https://staff.example.com") == b"https://staff.example.com"
        assert fw.keyvalet_tls_allowed_origin(b"http://localhost:8765") == b"http://localhost:8765"

        # Actual LAN renewal adapters: only the active key/hostname/Origins may
        # be copied, and every generation/hash is rechecked inside the TLS lock.
        fw.keyvalet_tls_renew_prepare.argtypes=[C.c_uint,C.c_void_p,C.c_void_p]
        fw.keyvalet_tls_renew_install.argtypes=[C.c_uint,C.c_uint,C.c_void_p,C.c_char_p,C.c_size_t]
        fw.keyvalet_tls_renew_activate.argtypes=[C.c_uint,C.c_uint,C.c_void_p,C.c_void_p]
        fw.keyvalet_tls_renew_export.argtypes=[C.c_uint,C.c_void_p,C.c_size_t]
        generation=fw.test_generation()
        hostname_pin=C.create_string_buffer(hashlib.sha256(host).digest())
        spki_pin=C.create_string_buffer(expected[0])
        assert fw.keyvalet_tls_renew_prepare(generation+1,hostname_pin,spki_pin)!=0
        assert fw.keyvalet_tls_renew_prepare(generation,C.create_string_buffer(bytes(32)),spki_pin)!=0
        assert fw.keyvalet_tls_renew_prepare(generation,hostname_pin,C.create_string_buffer(bytes(32)))!=0
        assert fw.keyvalet_tls_renew_prepare(generation,hostname_pin,spki_pin)==0
        candidate=fw.test_candidate_generation()
        assert candidate==generation+1 and public()[1]==original_key
        renewal_csr=C.create_string_buffer(1025)
        assert fw.keyvalet_tls_renew_export(candidate+1,renewal_csr,len(renewal_csr))!=0
        assert fw.keyvalet_tls_renew_export(candidate,renewal_csr,len(renewal_csr))==0
        assert b'PRIVATE' not in renewal_csr.value
        renewal=certificate(renewal_csr.value)
        renewal_pin=C.create_string_buffer(hashlib.sha256(renewal).digest())
        assert fw.keyvalet_tls_renew_install(generation,candidate,C.create_string_buffer(bytes(32)),renewal,len(renewal))!=0
        assert fw.keyvalet_tls_renew_install(generation,candidate+1,renewal_pin,renewal,len(renewal))!=0
        wrong=certificate(renewal_csr.value,san='DNS:wrong.example.com')
        assert fw.keyvalet_tls_renew_install(generation,candidate,C.create_string_buffer(hashlib.sha256(wrong).digest()),wrong,len(wrong))!=0
        malformed=b'not a certificate'
        assert fw.keyvalet_tls_renew_install(generation,candidate,C.create_string_buffer(hashlib.sha256(malformed).digest()),malformed,len(malformed))!=0
        assert fw.keyvalet_tls_renew_install(generation,candidate,renewal_pin,renewal,len(renewal))==0
        assert fw.test_generation()==generation and public(False)[1]==original_key
        for failure in (1,2,3):
            fw.test_failure(failure)
            assert fw.keyvalet_tls_renew_install(generation,candidate,renewal_pin,renewal,len(renewal))!=0
            assert not fw.test_writable() and fw.test_generation()==generation and public(False)[1]==original_key
            assert fw.test_reboot()==0 and fw.test_generation()==generation and public(False)[1]==original_key
        leaf,chain=C.create_string_buffer(32),C.create_string_buffer(32)
        assert fw.test_candidate_fingerprint(0,leaf)==0 and fw.test_candidate_fingerprint(1,chain)==0
        renewal_ders=[base64.b64decode(block) for block in re.findall(rb'-----BEGIN CERTIFICATE-----\s*(.*?)\s*-----END CERTIFICATE-----',renewal,re.S)]
        assert leaf.raw==hashlib.sha256(renewal_ders[0]).digest()
        assert chain.raw==hashlib.sha256(b''.join(struct.pack('>I',len(d))+d for d in renewal_ders)).digest()
        assert fw.keyvalet_tls_renew_activate(generation,candidate,C.create_string_buffer(bytes(32)),chain)!=0
        assert fw.keyvalet_tls_renew_activate(generation+1,candidate,leaf,chain)!=0
        for failure in (1,2,3):
            fw.test_failure(failure)
            assert fw.keyvalet_tls_renew_activate(generation,candidate,leaf,chain)!=0 and not fw.test_writable()
            assert public(False)[1]==original_key
            assert fw.test_reboot()==0 and public(False)[1]==original_key
            if fw.test_generation()==candidate:
                assert fw.keyvalet_tls_renew_restore(candidate,generation)==0
            assert fw.test_generation()==generation
        assert fw.keyvalet_tls_renew_activate(generation,candidate,leaf,chain)==0
        assert fw.test_generation()==candidate and public(False)[1]==original_key
        # Failed listener handoff can select the retained, still-valid prior
        # certificate; no key changes and no implicit candidate activation.
        assert fw.keyvalet_tls_renew_restore(candidate,generation)==0
        assert fw.test_generation()==generation and public(False)[1]==original_key
        assert fw.keyvalet_tls_renew_activate(generation,candidate,leaf,chain)==0
        assert fw.test_reboot()==0 and fw.test_generation()==candidate and public(False)[1]==original_key
        print('PASS: production LAN renewal CSR, tuple/hash/SAN guards, same-key slots, explicit activation and prior-selector restore')

        # Candidate failure never replaces active credentials. Each error latches
        # writes off until reboot, including errors after an actually durable write.
        for failure in (1, 2, 3):
            fw.test_failure(failure)
            assert fw.test_prepare(host, 1) != 0 and not fw.test_writable()
            assert fw.test_ready() and public(False)[1] == original_key
            assert fw.test_prepare(host, 1) != 0
            assert fw.test_reboot() == 0 and fw.test_ready()
            assert public(False)[1] == original_key
            assert fw.keyvalet_tls_discard_candidate() == 0

        assert fw.test_prepare(host, 1) == 0
        next_csr, next_key = public()
        assert next_key != original_key and install(good) != 0
        assert install(certificate(next_csr)) == 0
        fw.test_failure(3)
        assert fw.keyvalet_tls_activate() != 0 and not fw.test_writable()
        assert public(False)[1] == original_key
        assert fw.test_reboot() == 0 and public(False)[1] == next_key
        assert fw.test_generation() > first_generation
        assert fw.keyvalet_tls_device_uid() == b"keyvalet-000102030405"
        assert usb(b"\x00")[1] == "NO_CANDIDATE"  # old slot is not a rollback candidate
        assert fw.keyvalet_tls_activate() != 0

        # Actual vendor transfer engine: integrity, bounds, ordering, expiration.
        data = json.dumps({"hostname": host.decode(), "origins": ["https://staff.example.com"], "rotate_key": False}).encode()
        begin = bytes((1, 1)) + struct.pack("<H", len(data)) + hashlib.sha256(data).digest()
        assert usb(begin) == ["OK"]
        assert usb(b"\x02\x01\x00a") is None
        assert usb(b"\x03") is None
        assert usb(begin) == ["OK"]
        assert usb(b"\x02\0\0" + data) == ["OK"]
        assert usb(b"\x03") == ["OK"]
        assert public()[1] == next_key
        assert usb(begin[:-1] + bytes((begin[-1] ^ 1,))) == ["OK"]
        assert usb(b"\x02\0\0" + data) == ["OK"]
        assert usb(b"\x03") is None
        assert usb(begin) == ["OK"]
        fw.test_micros(30000001)
        assert usb(b"\x03") is None
        assert usb(bytes((1, 2)) + struct.pack("<H", 6145) + bytes(32)) is None
        assert usb(b"\x04\x01\0\0") is not None
        assert usb(b"\x04\x01\xff\xff") is None
        assert usb(b"\x06") == ["OK"]
        assert usb(b"\x07") == ["OK"] and fw.test_ready()
        fw.test_clock(int(time.time()) + 31 * 86400, 1)
        assert not fw.test_ready()  # expired active tuple retained for USB recovery
        fw.test_clock(int(time.time()), 1)
        assert fw.test_ready()
        assert all(fw.test_event_count(11, action)>0 for action in (1,2,3))
        print("PASS: actual P-256/CSR/SAN/key/chain/time validation; durable candidate/selector faults; reboot/re-key; Origins; bounded USB integrity/order/expiry/recovery")


if __name__ == "__main__":
    main()
