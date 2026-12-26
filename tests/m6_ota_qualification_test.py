#!/usr/bin/env python3
"""Modeled bench client tests; RAM-generated credentials, no sockets or USB."""
import base64
import contextlib
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zlib
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import m6_ota_qualification as q


def point(key):
    return key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint).hex()


def sign(key, raw):
    r, s = utils.decode_dss_signature(key.sign(raw, ec.ECDSA(hashes.SHA256())))
    return (r.to_bytes(32, 'big') + s.to_bytes(32, 'big')).hex()


def image(recovery, marker):
    b = bytearray(32); b[0] = 0xe9; b[12] = 13; b[23] = 1
    b += marker + q.capability(recovery)
    return bytes(b) + bytes.fromhex(q.sha(b))


def profile(root, key, tls):
    p = dict(url='wss://device.example.com/api/v1/ws', origin='https://staff.example.com', uid='keyvalet-001122abcdef',
        installation_sha256='11'*32, lifecycle_epoch='22'*16, authority_epoch='1', policy_revision='1',
        authority_public_key=point(key), tls_public_key=point(tls), release_id='m6-qualification-only',
        tls_spki_sha256=q.sha(tls.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)))
    for name, recovery in [('installed_normal', False), ('recovery', True), ('new_normal', False)]:
        data = image(recovery, name.encode()); (root / (name + '.bin')).write_bytes(data)
        p[name + '_path'] = name + '.bin'; p[name + '_sha256'] = q.sha(data)
    path = root / 'profile.json'; path.write_text(json.dumps(p)); return path


class Model(q.Qualification):
    def __init__(self, p, key, tls):
        super().__init__(p, ['synthetic-signer'], io.StringIO(), clock=lambda: 1000000, pause=lambda _: None)
        self.key, self.tls, self.recovery, self.target_new = key, tls, False, False
        self.welcome = dict(boot_id='33'*16, session_id='44'*16)
        self.releases = 0
        self.raw_record, self.offset, self.mutations, self.fault = bytes(512), 0, [], None

    def block(self):
        raw = bytearray(1024); raw[:8] = b'KVMSTAT2'; raw[8] = 1; raw[9] = bool(any(self.raw_record)); raw[10] = 3; raw[11] = self.recovery
        slot = 0x10000 if self.recovery else 0x290000
        struct.pack_into('<5I', raw, 12, slot, slot, 2, self.offset, 0)
        raw[32:48] = bytes.fromhex(self.welcome['boot_id'])
        name = 'recovery' if self.recovery else 'new_normal' if self.target_new else 'installed_normal'
        raw[208:240] = self.p[name + '_bytes'][-32:]
        raw[240:752] = self.raw_record; raw[754] = raw[9] and self.raw_record[6] == 2
        raw[752] = raw[755] = bool(raw[9] and self.raw_record[6] == 1)
        return bytes(raw)

    def evidence(self, m, raw, nonce, operation):
        message = f"KEYVALET-STATE-RECEIPT-V1\n{self.p['uid']}\n{nonce}\n{operation}\n{q.sha(raw)}\n".encode()
        return dict(type='admin_maintenance_result', protocol_version=1, request_id=m['request_id'], accepted=True,
            code='STATE_EVIDENCE', backend_nonce=nonce, operation_id=operation, snapshot_base64=base64.b64encode(raw).decode(),
            snapshot_sha256=q.sha(raw), receipt_signature=sign(self.tls, message))

    def update_record(self, phase):
        r = bytearray(self.raw_record); r[6] = phase
        struct.pack_into('<I', r, 508, zlib.crc32(r[:508])); self.raw_record = bytes(r)

    def exchange(self, m):
        if m['type'] == 'admin_begin':
            self.begin = m
            c = dict(type='admin_challenge', protocol_version=1, request_id=m['request_id'], device_uid=self.p['uid'],
                installation_id_sha256=self.p['installation_sha256'], lifecycle_epoch=self.p['lifecycle_epoch'],
                active_authority_epoch='1', active_authority_sha256=self.p['authority_sha256'], device_policy_revision='1',
                boot_id=self.welcome['boot_id'], session_id=self.welcome['session_id'], challenge='55'*32,
                operation=m['operation'], payload_sha256=q.sha(bytes.fromhex(m['payload_hex'])), challenge_expires_in_s=30)
            if self.fault in c: c[self.fault] = 'invalid'
            return c
        if m['type'] == 'admin_proof':
            q.verify_signature(point(self.key), q.canonical(m), m['signature'])
            payload = bytes.fromhex(self.begin['payload_hex']); nonce = payload[:32].hex(); self.operation = m['operation_id']
            if m['operation'] == 'VERIFY_STATE':
                snapshot = dict(protocol_version=1, state_format=2, device_uid=self.p['uid'], installation_id_sha256=self.p['installation_sha256'],
                    lifecycle_epoch=self.p['lifecycle_epoch'], authority_epoch='1', authority_sha256=self.p['authority_sha256'], policy_revision='1',
                    enabled=False, successor_staged=False, lifecycle_state=1, trust_healthy=True, replay_healthy=True, admin_storage_healthy=True,
                    boot_health=True, ota_state=2, boot_id=self.welcome['boot_id'], tls_spki_sha256=self.p['tls_spki_sha256'], actuation_inhibited=True,
                    operation_id=m['operation_id'], outcome='APPLIED', recovery=self.recovery)
                if self.fault in snapshot: snapshot[self.fault] = 4294967295 if self.fault == 'ota_state' else False
            else:
                self.mutations.append(m['operation'])
                if self.fault == 'lost-ack': raise ConnectionError('modeled lost ACK')
                if m['operation'] != 'FIRMWARE_ACTIVATE':
                    name = 'recovery' if m['operation'] == 'FIRMWARE_ENTER_RECOVERY' else 'new_normal'
                    r = bytearray(512); r[:6] = b'KVMT\x01\x01'; r[8:24] = payload[40:56]; r[24:40] = bytes.fromhex(m['operation_id'])
                    struct.pack_into('<II', r, 80, 0x10000 if name == 'recovery' else 0x290000, len(self.p[name + '_bytes']))
                    r[88:472] = self.p[name + '_manifest']; r[472:504] = payload[124:156]; self.raw_record = bytes(r)
                else:
                    r = bytearray(self.raw_record); r[24:40] = bytes.fromhex(m['operation_id']); self.raw_record = bytes(r)
                self.update_record(1 if m['operation'] == 'FIRMWARE_STAGE' else 3)
                snapshot = dict(maintenance_v2=base64.b64encode(self.block()).decode(), outcome=2)
            self.receipt_raw = json.dumps(snapshot, separators=(',', ':')).encode()
            r = self.evidence(m, self.receipt_raw, nonce, m['operation_id'])
            r.update(type='admin_result', code='VERIFIED' if m['operation'] == 'VERIFY_STATE' else 'APPLIED',
                snapshot_id='66'*16, snapshot_bytes=len(self.receipt_raw), snapshot_expires_in_s=30)
            return r
        if m['type'] == 'admin_receipt_release':
            assert m['operation_id'] == self.operation and m['snapshot_id'] == '66'*16
            self.releases += 1
            return dict(type='admin_result', protocol_version=1, request_id=m['request_id'],
                        accepted=True, code='RELEASED', operation_id=self.operation,
                        snapshot_id=m['snapshot_id'])
        if m['type'] == 'admin_read':
            return dict(type='admin_chunk', operation_id=m['operation_id'], snapshot_id=m['snapshot_id'], offset=m['offset'],
                hex=self.receipt_raw[m['offset']:m['offset'] + m['length']].hex())
        if m['type'] == 'admin_maintenance_status':
            return self.evidence(m, self.block(), m['verification_nonce'], m['operation_id'])
        if m['type'] == 'admin_maintenance_manifest': return dict(code='MANIFEST_INSPECTED_NOT_AUTHORIZED')
        if m['type'] == 'admin_maintenance_chunk':
            assert m['offset'] == self.offset; self.offset += len(bytes.fromhex(m['hex']))
            return dict(code='CHUNK_ACCEPTED', offset=self.offset)
        if m['type'] == 'admin_maintenance_finish':
            self.update_record(2)
            payload = bytes.fromhex(self.begin['payload_hex'])
            return self.evidence(m, self.block(), payload[:32].hex(), self.operation)
        raise AssertionError(m['type'])


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.key = ec.generate_private_key(ec.SECP256R1()); self.tls = ec.generate_private_key(ec.SECP256R1())
        self.path = profile(Path(self.tmp.name), self.key, self.tls); self.p = q.load_profile(self.path)
        self.m = Model(self.p, self.key, self.tls)
        self.signer = patch.object(q.subprocess, 'run', side_effect=lambda *a, **kw: SimpleNamespace(stdout=sign(self.key, kw['input']).encode()))
        self.signer.start(); self.addCleanup(self.signer.stop)

    def test_explicit_receipt_release_is_capability_gated(self):
        self.m.inspect()
        self.assertEqual(self.m.releases, 0)
        self.m.welcome['capabilities'] = {'snapshot_release_v1': True}
        self.m.inspect()
        self.assertEqual(self.m.releases, 1)

    def test_recovery_first_sequence_and_fresh_final_normal_identity(self):
        s = self.m.inspect(); self.m.transition('enter-recovery', s)
        self.m.recovery = True; self.m.welcome['boot_id'] = '77'*16
        s = self.m.inspect(); s = self.m.transition('stage', s)
        self.assertEqual(s['phase'], 2); self.m.transition('activate', s)
        self.m.recovery = False; self.m.target_new = True; self.m.welcome['boot_id'] = '88'*16
        self.m.inspect('new_normal')
        self.assertEqual(self.m.mutations, ['FIRMWARE_ENTER_RECOVERY', 'FIRMWARE_STAGE', 'FIRMWARE_ACTIVATE'])

    def test_wrong_binding_stale_challenge_health_unknown_sdk_and_old_format(self):
        for fault in ['device_uid', 'installation_id_sha256', 'lifecycle_epoch', 'active_authority_sha256', 'boot_id',
                      'session_id', 'challenge_expires_in_s', 'boot_health', 'state_format', 'ota_state']:
            with self.subTest(fault=fault):
                m = Model(self.p, self.key, self.tls); m.fault = fault
                with self.assertRaises(Exception): m.inspect()
                self.assertEqual(m.mutations, [])

    def test_no_normal_to_normal_stage_or_unstaged_activation(self):
        s = self.m.inspect()
        with self.assertRaises(ValueError): self.m.transition('stage', s)
        self.m.recovery = True; s = self.m.inspect()
        with self.assertRaises(ValueError): self.m.transition('activate', s)
        self.assertEqual(self.m.mutations, [])

    def test_expired_authorized_stage_requires_fresh_proof_not_chunk_resume(self):
        self.m.recovery = True
        state = self.m.inspect(); self.m.transition('stage', state)
        self.m.update_record(1)
        self.m.offset = 0  # close_transfer() discards RAM progress on expiry.
        raw = bytearray(self.m.block())
        raw[752:756] = bytes(4)  # Expiry closes the live transfer/SDK handle.
        struct.pack_into('<I', raw, 28, 0x107)
        state = q.decode_status(raw)
        self.assertTrue(self.m.expired_stage(state))
        count = len(self.m.mutations)
        self.m.transition('stage', state)
        self.assertEqual(self.m.mutations[count:], ['FIRMWARE_STAGE'])
        for index, value in [(752, 1), (753, 1), (754, 1), (755, 1)]:
            bad = dict(state, raw=state['raw'][:index]+bytes([value])+state['raw'][index+1:])
            self.assertFalse(self.m.expired_stage(bad))
        for change in [dict(error=0x102), dict(offset=768), dict(recovery=False), dict(phase=2)]:
            self.assertFalse(self.m.expired_stage(dict(state, **change)))
        bad = bytearray(state['record']); bad[472] ^= 1
        with self.assertRaises(ValueError): self.m.expired_stage(dict(state, record=bytes(bad)))
        with self.assertRaises(ValueError): self.m.transition('activate', state)

    def test_lost_activation_ack_stops_with_durable_public_intent_no_retry(self):
        self.m.recovery = True; s = self.m.inspect(); s = self.m.transition('stage', s)
        self.m.fault = 'lost-ack'
        with self.assertRaises(ConnectionError): self.m.transition('activate', s)
        self.assertEqual(self.m.mutations.count('FIRMWARE_ACTIVATE'), 1)
        self.assertIn('proof-intent', self.m.log.getvalue())

    def test_wrong_tls_key_nonce_and_signature_are_rejected(self):
        raw = b'public snapshot'; r = self.m.evidence({'request_id':'a'}, raw, 'aa'*32, 'bb'*16)
        for mutate in [lambda d: d.update(backend_nonce='cc'*32), lambda d: d.update(receipt_signature='00'*64), lambda d: d.update(snapshot_sha256='00'*32)]:
            bad = dict(r); mutate(bad)
            with self.assertRaises(Exception): q.signed_bytes(self.p, bad, raw, 'aa'*32, 'bb'*16)
        p = dict(self.p, tls_public_key=point(self.key))
        with self.assertRaises(Exception): q.signed_bytes(p, r, raw, 'aa'*32, 'bb'*16)

    def test_corrupt_bytes_floating_release_and_unchanged_target_rejected_offline(self):
        for mutate in [lambda p: p.update(new_normal_sha256='00'*32), lambda p: p.update(release_id='latest'),
                       lambda p: p.update(new_normal_path=p['installed_normal_path'],new_normal_sha256=p['installed_normal_sha256'])]:
            p = json.loads(self.path.read_text()); mutate(p); self.path.write_text(json.dumps(p))
            with self.assertRaises(ValueError): q.load_profile(self.path)
            self.path = profile(Path(self.tmp.name), self.key, self.tls)

    def test_status_record_corruption_and_unknown_sdk_fail_closed(self):
        raw = bytearray(self.m.block()); raw[20:24] = (2**32-1).to_bytes(4,'little')
        with self.assertRaises(ValueError): q.decode_status(raw)
        raw = bytearray(self.m.block()); raw[:8] = b'KVMSTAT1'
        with self.assertRaises(ValueError): q.decode_status(raw)

    def test_wrong_completed_record_never_authorizes_activation(self):
        self.m.recovery = True; s = self.m.inspect(); self.m.transition('stage', s)
        raw = bytearray(self.m.raw_record); raw[88 + 188] ^= 1
        self.m.raw_record = bytes(raw); self.m.update_record(2)
        s = self.m.inspect()
        with self.assertRaises(ValueError): self.m.transition('activate', s)
        self.assertNotIn('FIRMWARE_ACTIVATE', self.m.mutations)

    def test_duplicate_json_fields_and_plaintext_profile_rejected(self):
        with self.assertRaises(ValueError): q.strict_json('{"a":1,"a":2}')
        p = json.loads(self.path.read_text()); p['url'] = 'ws://device.example.com/api/v1/ws'
        self.path.write_text(json.dumps(p))
        with self.assertRaises(ValueError): q.load_profile(self.path)

    def test_production_exchange_masks_frames_and_enforces_reply_and_size_bounds(self):
        frames = []
        client = q.Qualification(self.p, [], io.StringIO())
        client.connection = SimpleNamespace(sendall=frames.append)
        client.receive = lambda: dict(request_id='ab'*16, protocol_version=1, accepted=True)
        m = dict(type='admin_maintenance_manifest', protocol_version=1, request_id='ab'*16, manifest_hex='11'*384)
        client.exchange(m)
        wire = frames[0]; self.assertEqual(wire[:2], b'\x81\xfe')
        count = struct.unpack('!H', wire[2:4])[0]; mask = wire[4:8]
        decoded = bytes(v ^ mask[i % 4] for i, v in enumerate(wire[8:]))
        self.assertEqual(len(decoded), count); self.assertEqual(json.loads(decoded), m)
        with self.assertRaises(ValueError): client.exchange(dict(m, manifest_hex='11'*2000))
        client.receive = lambda: dict(request_id='cd'*16, protocol_version=1)
        with self.assertRaises(ValueError): client.exchange(m)

    def test_signer_failure_or_expiry_never_transmits_a_mutating_proof(self):
        s = self.m.inspect()
        with patch.object(q.subprocess, 'run', side_effect=RuntimeError('synthetic signer failure')):
            with self.assertRaises(RuntimeError): self.m.transition('enter-recovery', s)
        self.assertEqual(self.m.mutations, [])
        ticks = iter([1000000,1000100]); self.m.clock = lambda: next(ticks)
        with self.assertRaises(ValueError): self.m.transition('enter-recovery', s)
        self.assertEqual(self.m.mutations, [])

    def test_failure_diagnostics_preserve_safe_code_and_exception(self):
        client = q.Qualification(self.p, [], io.StringIO())
        client.connection = SimpleNamespace(sendall=lambda _: None)
        client.receive = lambda: dict(request_id='ab'*16,protocol_version=1,
            accepted=False,code='TRANSFER_NOT_AUTHORIZED')
        with self.assertRaisesRegex(ValueError,'TRANSFER_NOT_AUTHORIZED'):
            client.exchange(dict(type='admin_maintenance_chunk',request_id='ab'*16))
        event=json.loads(client.log.getvalue())
        self.assertEqual(event['event'],'device-rejection')
        self.assertEqual(event['code'],'TRANSFER_NOT_AUTHORIZED')
        output=io.StringIO()
        with patch.object(sys,'argv',['qualification','--profile',str(self.path),
                '--signer','synthetic-only','--evidence',str(Path(self.tmp.name)/'failed.jsonl'),'inspect']), \
             patch.object(q.Qualification,'connect',side_effect=ValueError('MODELED_FAILURE')), \
             contextlib.redirect_stderr(output):
            with self.assertRaises(SystemExit):q.main()
        self.assertIn('ValueError: MODELED_FAILURE',output.getvalue())

    def test_slow_transfer_renews_before_expiry_without_repeating_chunks(self):
        self.m.recovery = True
        image_bytes = image(False, b'x' * 25000)
        self.p['new_normal_bytes'] = image_bytes
        self.p['new_normal_sha256'] = q.sha(image_bytes)
        self.p['new_normal_manifest'] = q.manifest(image_bytes, False, self.p['release_id'], q.PARTITION_SHA256)
        now = [1000000.0]; self.m.clock = lambda: now[0]
        original = self.m.exchange; chunks = []; renewal_offsets = []
        def exchange(message):
            if message['type'] == 'admin_maintenance_chunk':
                chunks.append(message['offset']); now[0] += 2
            if message['type'] == 'admin_proof' and message['operation'] == 'FIRMWARE_STAGE':
                renewal_offsets.append(self.m.offset)
            return original(message)
        self.m.exchange = exchange
        state = self.m.inspect(); result = self.m.transition('stage', state)
        self.assertEqual(result['phase'], 2)
        self.assertGreater(len(renewal_offsets), 1)
        self.assertEqual(chunks, list(range(0, len(image_bytes), 768)))
        self.assertEqual(renewal_offsets[0], 0)
        self.assertTrue(all(offset > 0 for offset in renewal_offsets[1:]))
        self.assertIn('transfer-renewed', self.m.log.getvalue())

    def test_completed_stage_historical_timeout_does_not_block_guarded_activation(self):
        self.m.recovery = True
        state = self.m.inspect(); self.m.transition('stage', state)
        self.m.offset = 0  # Production finish closes/reset RAM transfer state.
        raw = bytearray(self.m.block()); struct.pack_into('<I', raw, 28, 0x107)
        state = q.decode_status(raw)
        self.assertTrue(self.m.completed_stage_with_historical_timeout(state))
        for change in [dict(error=0x102),dict(recovery=False),dict(phase=1),dict(offset=768)]:
            self.assertFalse(self.m.completed_stage_with_historical_timeout(dict(state,**change)))
        for index, value in [(752,1),(753,1),(754,0),(755,1)]:
            bad = dict(state,raw=state['raw'][:index]+bytes([value])+state['raw'][index+1:])
            self.assertFalse(self.m.completed_stage_with_historical_timeout(bad))
        corrupt = bytearray(state['record']); corrupt[472] ^= 1
        with self.assertRaises(ValueError):self.m.completed_stage_with_historical_timeout(dict(state,record=bytes(corrupt)))
        self.m.transition('activate',state)
        self.assertEqual(self.m.mutations[-1],'FIRMWARE_ACTIVATE')

    def test_expired_or_lost_renewal_stops_without_retry(self):
        for fault in ('expired', 'lost'):
            with self.subTest(fault=fault):
                m = Model(self.p, self.key, self.tls); m.recovery = True
                now = [1000000.0]; m.clock = lambda: now[0]
                original = m.exchange; chunks = []; proofs = []
                def exchange(message):
                    if message['type'] == 'admin_maintenance_chunk':
                        chunks.append(message['offset'])
                        now[0] += 31 if fault == 'expired' else 21
                    if message['type'] == 'admin_proof' and message['operation'] == 'FIRMWARE_STAGE':
                        proofs.append(message['operation_id'])
                        if fault == 'lost' and len(proofs) == 2:
                            raise ConnectionError('modeled lost renewal acknowledgment')
                    return original(message)
                m.exchange = exchange; state = m.inspect()
                with self.assertRaises((ValueError, ConnectionError)): m.transition('stage', state)
                self.assertEqual(chunks, [0])
                self.assertEqual(len(proofs), 1 if fault == 'expired' else 2)


if __name__ == '__main__': unittest.main()
