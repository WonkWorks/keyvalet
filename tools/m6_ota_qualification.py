#!/usr/bin/env python3
"""Bounded bench qualification of production M6 ADMIN/WSS, not a product updater.

Never opens USB, creates credentials, disables TLS validation, retries mutations,
or contacts anything until explicitly invoked. The external operator signer takes
canonical ADMIN text on stdin and returns one lowercase P1363 signature on stdout.
"""
import argparse
import base64
import hashlib
import json
import io
import os
from pathlib import Path
import re
import secrets
import shlex
import struct
import subprocess
import time
import zlib
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from maintenance_manifest import manifest, capability
from package_firmware import PARTITION_SHA256
from ws_client import _open_websocket, _read_frame, _send_control_frame


def require(ok, message='Evidence or authorization mismatch; STOP'):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def strict_json(raw):
    def pairs(items):
        require(len(items) == len(dict(items)), 'Duplicate JSON fields')
        return dict(items)
    return json.loads(raw, object_pairs_hook=pairs)


def token(n=16):
    return secrets.token_hex(n)


def public(point):
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes.fromhex(point))


def verify_signature(point, raw, signature):
    sig = bytes.fromhex(signature)
    require(len(sig) == 64)
    public(point).verify(utils.encode_dss_signature(int.from_bytes(sig[:32], 'big'),
        int.from_bytes(sig[32:], 'big')), raw, ec.ECDSA(hashes.SHA256()))


def canonical(p):
    keys = ['device_uid', 'installation_id_sha256', 'lifecycle_epoch',
        'active_authority_epoch', 'device_policy_revision', 'boot_id', 'session_id',
        'challenge', 'operation_id', 'issued_at', 'expires_at', 'operation', 'payload_sha256']
    return ('KEYVALET-ADMIN-V1\n' + '\n'.join(str(p[k]) for k in keys) + '\n').encode()


def signed_bytes(p, r, raw, nonce, operation):
    require(r['protocol_version'] == 1 and r['accepted'] is True
        and r['backend_nonce'] == nonce and r['operation_id'] == operation
        and r['snapshot_sha256'] == sha(raw))
    message = f"KEYVALET-STATE-RECEIPT-V1\n{p['uid']}\n{nonce}\n{operation}\n{sha(raw)}\n".encode()
    verify_signature(p['tls_public_key'], message, r['receipt_signature'])


def decode_status(raw):
    require(len(raw) == 1024 and raw[:8] == b'KVMSTAT2' and raw[8] == 1
        and raw[9] in (0, 1) and raw[10] == 3 and raw[11] in (0, 1)
        and not any(raw[756:]) and all(x in (0, 1) for x in raw[752:756]))
    running, selected, sdk, offset, error = struct.unpack_from('<5I', raw, 12)
    require(sdk == 2 and running == (0x10000 if raw[11] else 0x290000))
    record = raw[240:752]
    if raw[9]:
        require(record[:6] == b'KVMT\x01\x01' and record[6] in (1, 2, 3)
            and record[7] == 0 and not any(record[504:508])
            and zlib.crc32(record[:508]) == struct.unpack_from('<I', record, 508)[0])
    else:
        require(not any(record))
    require(bool(raw[754]) == bool(raw[9] and record[6] == 2))
    return dict(raw=raw, record=record, recovery=bool(raw[11]), running=running,
        selected=selected, sdk=sdk, offset=offset, error=error, boot=raw[32:48].hex(),
        sdk_hash=raw[208:240].hex(), phase=record[6] if raw[9] else 0,
        transfer=record[8:24].hex() if raw[9] else None)


def load_profile(path):
    p = strict_json(path.read_text())
    required = {'url', 'origin', 'uid', 'installation_sha256', 'lifecycle_epoch',
        'authority_epoch', 'policy_revision', 'authority_public_key', 'tls_public_key',
        'tls_spki_sha256', 'installed_normal_path', 'installed_normal_sha256',
        'recovery_path', 'recovery_sha256', 'new_normal_path', 'new_normal_sha256', 'release_id'}
    require(set(p) == required, 'Exact public qualification profile required')
    url, origin = urlparse(p['url']), urlparse(p['origin'])
    require(url.scheme == 'wss' and url.hostname and not url.username and not url.password
        and url.path == '/api/v1/ws' and not url.query and not url.fragment
        and origin.scheme == 'https' and origin.hostname and not origin.username and not origin.password
        and not origin.path and not origin.query and not origin.fragment, 'Approved WSS URL and exact HTTPS Origin required')
    require(re.fullmatch(r'keyvalet-[0-9a-f]{12}', p['uid']) is not None)
    for key, size in [('installation_sha256', 32), ('lifecycle_epoch', 16), ('tls_spki_sha256', 32)]:
        require(re.fullmatch('[0-9a-f]{%d}' % (size * 2), p[key]) is not None and int(p[key], 16) != 0)
    for key in ['authority_epoch', 'policy_revision']:
        require(re.fullmatch('[1-9][0-9]*', p[key]) is not None and int(p[key]) < 2**64)
    tls = public(p['tls_public_key'])
    require(sha(tls.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)) == p['tls_spki_sha256'])
    public(p['authority_public_key'])
    for name, recovery in [('installed_normal', False), ('recovery', True), ('new_normal', False)]:
        data = (path.parent / p[name + '_path']).read_bytes()
        require(sha(data) == p[name + '_sha256'] and len(data) <= 0x280000
            and len(data) > 32 and data[0] == 0xe9 and data[12:14] == b'\x0d\x00'
            and data[23] == 1 and data[-32:] == hashlib.sha256(data[:-32]).digest()
            and data.count(capability(recovery)) == 1, 'Unapproved image bytes')
        p[name + '_bytes'] = data
    require(p['installed_normal_sha256'] != p['new_normal_sha256'], 'A genuine changed normal image is required')
    p['authority_sha256'] = sha(bytes.fromhex(p['authority_public_key']))
    # Enforce the canonical manifest generator before any network access.
    for name, recovery in [('recovery', True), ('new_normal', False)]:
        p[name + '_manifest'] = manifest(p[name + '_bytes'], recovery, p['release_id'], PARTITION_SHA256)
    return p


class Qualification:
    def __init__(self, profile, signer, evidence, clock=time.time, pause=time.sleep):
        self.p, self.signer, self.log = profile, signer, evidence
        self.clock, self.pause, self.connection = clock, pause, None
        self.welcome, self.snapshot = None, None

    def record(self, event, **values):
        self.log.write(json.dumps(dict(event=event, **values), sort_keys=True) + '\n')
        self.log.flush()
        try:
            descriptor = self.log.fileno()
        except (AttributeError, io.UnsupportedOperation):
            descriptor = None  # modeled in-memory test evidence only
        if descriptor is not None:
            os.fsync(descriptor)

    def connect(self):
        self.connection = _open_websocket(self.p['url'], self.p['origin'])
        peer = x509.load_der_x509_certificate(self.connection.getpeercert(binary_form=True)).public_key()
        require(sha(peer.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)) == self.p['tls_spki_sha256'])
        self.welcome = self.receive()
        require(self.welcome['type'] == 'welcome' and self.welcome['protocol_version'] == 1
            and self.welcome['device_uid'] == self.p['uid']
            and self.welcome['connection_state'] == 'CONNECTED_UNVERIFIED'
            and self.welcome['capabilities'].get('admin_v1') is True)
        for field in ['boot_id', 'session_id']:
            require(re.fullmatch('[0-9a-f]{32}', self.welcome[field]) is not None and int(self.welcome[field], 16) != 0)

    def close(self):
        if self.connection:
            self.connection.close()
        self.connection = None

    def receive(self):
        for _ in range(16):
            opcode, raw = _read_frame(self.connection)
            if opcode == 9:
                _send_control_frame(self.connection, 10, raw)
                continue
            if opcode == 10:
                continue
            require(opcode == 1 and len(raw) <= 2047, 'Connection lost or invalid response; do not retry mutation')
            return strict_json(raw.decode('ascii'))
        raise ValueError('Excessive control frames')

    def exchange(self, message):
        raw = json.dumps(message, separators=(',', ':'), ensure_ascii=True).encode('ascii')
        require(len(raw) <= 2047)
        mask = secrets.token_bytes(4)
        header = bytes([0x81, 0x80 | len(raw)]) if len(raw) < 126 else b'\x81\xfe' + struct.pack('!H', len(raw))
        self.connection.sendall(header + mask + bytes(v ^ mask[i % 4] for i, v in enumerate(raw)))
        r = self.receive()
        require(r.get('request_id') == message['request_id'] and r.get('protocol_version') == 1)
        code = r.get('code', '')
        safe_code = code if isinstance(code, str) and re.fullmatch('[A-Z0-9_]{1,64}', code) else 'UNSPECIFIED'
        if r.get('accepted', True) is not True:
            self.record('device-rejection', request_type=message['type'],
                request_id=message['request_id'], code=safe_code, at=self.clock())
        require(r.get('accepted', True) is True, 'Device rejected operation: ' + safe_code + '; no retry')
        return r

    def request(self, frame_type, **values):
        return self.exchange(dict(type=frame_type, protocol_version=1, request_id=token(), **values))

    def receipt(self, r, nonce, operation):
        require(0 < r['snapshot_bytes'] <= 1536 and r['snapshot_expires_in_s'] == 30)
        raw = b''
        while len(raw) < r['snapshot_bytes']:
            offset = len(raw)
            c = self.request('admin_read', operation_id=operation, snapshot_id=r['snapshot_id'], offset=offset,
                length=min(512, r['snapshot_bytes'] - offset))
            chunk = bytes.fromhex(c['hex'])
            require(c['type'] == 'admin_chunk' and c['operation_id'] == operation and c['snapshot_id'] == r['snapshot_id']
                and c['offset'] == offset and 0 < len(chunk) <= min(512, r['snapshot_bytes'] - offset))
            raw += chunk
        signed_bytes(self.p, r, raw, nonce, operation)
        self.record('signed-receipt', envelope=r, snapshot_hex=raw.hex())
        state = strict_json(raw)
        if self.welcome.get('capabilities', {}).get('snapshot_release_v1') is True:
            release = self.request('admin_receipt_release', operation_id=operation,
                                   snapshot_id=r['snapshot_id'])
            require(release['type'] == 'admin_result' and release['accepted'] is True
                    and release['code'] == 'RELEASED' and release['operation_id'] == operation
                    and release['snapshot_id'] == r['snapshot_id'])
        return state

    def admin(self, operation, payload, nonce):
        self.pause(1.1)
        request_id, op = token(), token()
        self.last_operation = op
        c = self.exchange(dict(type='admin_begin', protocol_version=1, request_id=request_id,
            operation=operation, payload_hex=payload.hex()))
        expected = dict(type='admin_challenge', protocol_version=1, request_id=request_id,
            device_uid=self.p['uid'], installation_id_sha256=self.p['installation_sha256'],
            lifecycle_epoch=self.p['lifecycle_epoch'], active_authority_epoch=self.p['authority_epoch'],
            active_authority_sha256=self.p['authority_sha256'], device_policy_revision=self.p['policy_revision'],
            boot_id=self.welcome['boot_id'], session_id=self.welcome['session_id'], operation=operation,
            payload_sha256=sha(payload), challenge_expires_in_s=30)
        require(set(c) == set(expected) | {'challenge'} and all(c[k] == v for k, v in expected.items()))
        require(re.fullmatch('[0-9a-f]{64}', c['challenge']) is not None and int(c['challenge'], 16) != 0)
        now = int(self.clock())
        proof = {k: v for k, v in c.items() if k not in ['active_authority_sha256', 'challenge_expires_in_s']}
        proof.update(type='admin_proof', operation_id=op, issued_at=now, expires_at=now + 30)
        signature = subprocess.run(self.signer, input=canonical(proof), stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, check=True, timeout=10).stdout.decode('ascii').strip()
        verify_signature(self.p['authority_public_key'], canonical(proof), signature)
        proof['signature'] = signature
        # Persist intent before transmission. A lost acknowledgment stops this
        # invocation; no reconnect loop ever repeats any state-changing proof.
        self.record('proof-intent', proof=proof, payload_hex=payload.hex())
        require(self.clock() < proof['expires_at'])
        r = self.exchange(proof)
        require(r['type'] == 'admin_result' and r['code'] == ('VERIFIED' if operation == 'VERIFY_STATE' else 'APPLIED'))
        result = self.receipt(r, nonce, op)
        require(self.clock() < proof['expires_at'], 'Proof expired; fresh evidence required')
        self.last_proof_expires = proof['expires_at']
        if operation == 'VERIFY_STATE':
            return result
        require(set(result) == {'maintenance_v2', 'outcome'} and result['outcome'] == 2)
        return self.status_bytes(base64.b64decode(result['maintenance_v2'], validate=True))

    def status_bytes(self, raw):
        s = decode_status(raw)
        require(self.snapshot is not None and s['boot'] == self.snapshot['boot_id']
            and s['recovery'] == self.snapshot['recovery'] and s['sdk'] == self.snapshot['ota_state'])
        require(s['sdk_hash'] == self.p['recovery_bytes' if s['recovery'] else self.expected_normal + '_bytes'][-32:].hex())
        return s

    def inspect(self, expected_normal='installed_normal'):
        self.expected_normal = expected_normal
        nonce = token(32)
        p = bytes.fromhex(nonce) + struct.pack('<Q', int(self.p['policy_revision']))
        s = self.admin('VERIFY_STATE', p, nonce)
        expected = dict(protocol_version=1, state_format=2, device_uid=self.p['uid'],
            installation_id_sha256=self.p['installation_sha256'], lifecycle_epoch=self.p['lifecycle_epoch'],
            authority_epoch=self.p['authority_epoch'], authority_sha256=self.p['authority_sha256'],
            policy_revision=self.p['policy_revision'], enabled=False, successor_staged=False, lifecycle_state=1,
            trust_healthy=True, replay_healthy=True, admin_storage_healthy=True, boot_health=True,
            ota_state=2, boot_id=self.welcome['boot_id'], tls_spki_sha256=self.p['tls_spki_sha256'], actuation_inhibited=True)
        require(all(type(s.get(k)) is type(v) and s[k] == v for k, v in expected.items()))
        require(s.get('operation_id') == self.last_operation and s.get('outcome') == 'APPLIED' and type(s.get('recovery')) is bool)
        self.snapshot = s
        return self.status()

    def status(self):
        self.pause(1.1)
        nonce, operation = token(32), token()
        r = self.request('admin_maintenance_status', kind='firmware', verification_nonce=nonce, operation_id=operation)
        require(r['type'] == 'admin_maintenance_result' and r['code'] == 'STATE_EVIDENCE')
        raw = base64.b64decode(r['snapshot_base64'], validate=True)
        signed_bytes(self.p, r, raw, nonce, operation)
        self.record('signed-status', envelope=r)
        return self.status_bytes(raw)

    def transition(self, action, s):
        require(action in ['enter-recovery', 'stage', 'activate'])
        require(s['selected'] == s['running'] and
            (not s['error'] or action == 'stage' and self.expired_stage(s)
             or action == 'activate' and self.completed_stage_with_historical_timeout(s)))
        require(s['recovery'] == (action != 'enter-recovery'))
        nonce = token(32)
        common = bytes.fromhex(nonce) + struct.pack('<Q', int(self.p['policy_revision']))
        if action == 'activate':
            require(s['phase'] == 2 and not s['raw'][752] and s['raw'][754] == 1)
            self.check_record(s, 'new_normal')
            transfer = s['transfer']
            normalized = bytearray(s['record']); normalized[72:80] = bytes(8); normalized[508:] = bytes(4)
            payload = common + bytes.fromhex(transfer) + hashlib.sha256(normalized).digest()
            operation = 'FIRMWARE_ACTIVATE'
        else:
            require(not s['raw'][752] and not s['raw'][753], 'Uncertain/live operation: reconcile before continuing')
            transfer = token(); name = 'recovery' if action == 'enter-recovery' else 'new_normal'
            image, metadata = self.p[name + '_bytes'], self.p[name + '_manifest']
            r = self.request('admin_maintenance_manifest', manifest_hex=metadata.hex())
            require(r['code'] == 'MANIFEST_INSPECTED_NOT_AUTHORIZED')
            fallback = self.p['installed_normal_sha256' if action == 'enter-recovery' else 'recovery_sha256']
            payload = common + bytes.fromhex(transfer) + hashlib.sha256(image).digest() + struct.pack('<I', len(image)) + hashlib.sha256(metadata).digest() + bytes.fromhex(fallback)
            operation = 'FIRMWARE_ENTER_RECOVERY' if action == 'enter-recovery' else 'FIRMWARE_STAGE'
        result = self.admin(operation, payload, nonce)
        stage_operation = self.last_operation
        require(result['transfer'] == transfer and result['phase'] == (1 if action == 'stage' else 3))
        require(result['record'][24:40].hex() == stage_operation)
        self.check_record(result, 'recovery' if action == 'enter-recovery' else 'new_normal')
        if action == 'stage':
            image = self.p['new_normal_bytes']
            def renew_if_needed(offset):
                nonlocal nonce, payload, stage_operation
                if self.clock() < self.last_proof_expires - 10:
                    return
                # Renew BEFORE expiry on this same WSS session and transfer.
                # Production preserves the open handle/offset only for an
                # exact live transfer/image/lifecycle match. Never reconnect
                # or restart a chunk stream under an uncertain authorization.
                require(self.clock() < self.last_proof_expires,
                    'Transfer authorization expired; stop and inspect, no retry')
                nonce = token(32)
                payload = bytes.fromhex(nonce) + payload[32:]
                renewed = self.admin('FIRMWARE_STAGE', payload, nonce)
                stage_operation = self.last_operation
                require(renewed['transfer'] == transfer and renewed['phase'] == 1
                    and renewed['offset'] == offset and renewed['raw'][752] == 1
                    and renewed['raw'][755] == 1
                    and renewed['record'][24:40].hex() == stage_operation,
                    'Transfer renewal state mismatch; stop and inspect')
                self.check_record(renewed, 'new_normal')
                self.record('transfer-renewed', transfer=transfer, offset=offset,
                    operation_id=stage_operation, expires_at=self.last_proof_expires)
            for offset in range(0, len(image), 768):
                renew_if_needed(offset)
                self.record('chunk-intent', transfer=transfer, offset=offset,
                    length=len(image[offset:offset + 768]), at=self.clock())
                r = self.request('admin_maintenance_chunk', transfer_id=transfer, offset=offset, hex=image[offset:offset + 768].hex())
                require(r['code'] == 'CHUNK_ACCEPTED' and r['offset'] == min(offset + 768, len(image)))
                self.record('chunk-acknowledged', transfer=transfer, offset=r['offset'], at=self.clock())
            renew_if_needed(len(image))
            r = self.request('admin_maintenance_finish', transfer_id=transfer)
            require(r['code'] == 'STATE_EVIDENCE')
            raw = base64.b64decode(r['snapshot_base64'], validate=True)
            signed_bytes(self.p, r, raw, nonce, stage_operation)
            result = self.status_bytes(raw)
            require(result['phase'] == 2 and result['transfer'] == transfer)
            self.check_record(result, 'new_normal')
            self.record('durable-staged', envelope=r)
        self.record('transition-completed', action=action, transfer=transfer)
        return result

    def expired_stage(self, s):
        # expire()/close_transfer() retain AUTHORIZED and a sticky RAM timeout,
        # but destroy the SDK handle/progress. Only a NEW signed stage can
        # restart at zero; this never authorizes raw chunk resume or activation.
        if not (s['error'] == 0x107 and s['recovery'] and s['phase'] == 1
                and s['offset'] == 0 and not any(s['raw'][752:756])):
            return False
        self.check_record(s, 'new_normal')
        return True

    def completed_stage_with_historical_timeout(self, s):
        # s_error is sticky RAM diagnostics, not a staging outcome. A completed
        # signed STAGED record plus firmware's activation-time image validation
        # is authoritative. Never relax any other error or in-flight state.
        if not (s['error'] == 0x107 and s['recovery'] and s['phase'] == 2
                and s['offset'] == 0 and s['raw'][752:756] == b'\x00\x00\x01\x00'):
            return False
        self.check_record(s, 'new_normal')
        return True

    def check_record(self, s, name):
        record = s['record']
        target = 0x10000 if name == 'recovery' else 0x290000
        require(struct.unpack_from('<II', record, 80) == (target, len(self.p[name + '_bytes']))
            and record[88:472] == self.p[name + '_manifest']
            and record[472:504].hex() == self.p['installed_normal_sha256' if name == 'recovery' else 'recovery_sha256'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', type=Path, required=True)
    parser.add_argument('--signer', required=True, help='operator-controlled executable/arguments; no shell')
    parser.add_argument('--evidence', type=Path, required=True, help='new public JSONL evidence; never overwrite')
    parser.add_argument('action', choices=['inspect', 'enter-recovery', 'stage', 'activate', 'confirm-new-normal'])
    a = parser.parse_args(); q = None
    try:
        p = load_profile(a.profile)
        with a.evidence.open('x') as evidence:
            q = Qualification(p, shlex.split(a.signer), evidence)
            q.connect(); s = q.inspect('new_normal' if a.action == 'confirm-new-normal' else 'installed_normal')
            if a.action in ['enter-recovery', 'stage', 'activate']:
                q.transition(a.action, s)
            elif a.action == 'confirm-new-normal':
                require(not s['recovery'] and s['running'] == s['selected'] == 0x290000)
                q.record('NETWORK_OTA_CONFIRMED', normal_sha256=p['new_normal_sha256'])
            print('Stage verified; inspect evidence. No automatic reconnect, retry or next stage.')
    except Exception as error:
        # No signer stdout/stderr, proof, key material or raw response is printed.
        detail = str(error).replace('\n', ' ')[:256] if isinstance(error, (ValueError, OSError)) else ''
        parser.exit(1, 'STOP: ' + type(error).__name__ + ': ' + detail +
            '; qualification failed or outcome uncertain. Preserve evidence; do not repeat activation blindly.\n')
    finally:
        if q:
            q.close()


if __name__ == '__main__':
    main()
