#!/usr/bin/env python3
"""Real service/parser/P-256/snapshot/serializer. Only platform state is mocked."""
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from host_dependencies import sdk, libraries

ROOT=Path(__file__).resolve().parents[1]
IDF=sdk()
checks=0
def check(value):
    global checks
    assert value
    checks+=1

with tempfile.TemporaryDirectory(prefix='keyvalet-readiness-') as directory:
    for recovery in (False,True):
        path=Path(directory)/('recovery.so' if recovery else 'normal.so')
        cmd=['cc','-shared','-fPIC','-D_GNU_SOURCE','-std=c11','-Wall','-Wextra','-Werror',
             '-DCONFIG_KEYVALET_FOUNDATION=1',*(['-DCONFIG_KEYVALET_RECOVERY_ONLY=1'] if recovery else []),
             '-I'+str(ROOT/'tests/readiness_stubs'),'-I'+str(ROOT/'tests/host_stubs'),'-I'+str(ROOT/'main'),
             '-I'+str(IDF/'components/json/cJSON'),'-I'+str(IDF/'components/mbedtls/mbedtls/include'),
             *[str(ROOT/p) for p in ['tests/readiness_fixture.c','main/readiness.c','main/unlock_contract.c','main/protocol_json.c','main/lifecycle.c','main/replay_record.c','main/replay_window.c','main/diagnostic_snapshot.c','main/device_diagnostics.c','main/connectivity_state.c','main/journal_history.c']],
             str(ROOT/'tests/event_log_stub.c'),str(IDF/'components/json/cJSON/cJSON.c'),*libraries('mbedcrypto'),'-lpthread','-o',str(path)]
        subprocess.run(cmd,check=True)
        f=C.CDLL(str(path))
        for name in ('fixture_handle','fixture_identity','fixture_sign','fixture_disconnected_diagnostics'):
            getattr(f,name).restype=C.c_char_p
        f.fixture_connect.argtypes=[C.c_int,C.c_char_p]
        f.fixture_handle.argtypes=[C.c_int,C.c_char_p]
        f.fixture_exchange.argtypes=[C.c_int,C.c_char_p,C.c_char_p,C.c_size_t]
        f.fixture_sign.argtypes=[C.c_char_p,C.c_int]
        def send(value,fd=10):
            text=value if isinstance(value,str) else json.dumps(value,separators=(',',':'))
            return json.loads(f.fixture_handle(fd,text.encode()))
        def reset():
            f.fixture_reset();check(f.fixture_connect(10,b'https://staff.example.com')==1)
        def begin(fd=10):return send({'type':'readiness_begin','protocol_version':1,'request_id':'11'*16},fd)
        def proof(c,bad=False,authorization='22'*16):
            p={k:v for k,v in c.items() if k not in ('challenge_expires_in_s',)}
            p.update(type='readiness_proof',origin='https://staff.example.com',authorization_id=authorization,issued_at=1800000000,expires_at=1800000060)
            keys=['device_uid','installation_id_sha256','lifecycle_epoch','authority_epoch','authority_sha256','device_policy_revision','boot_id','session_id','challenge','origin','authorization_id','issued_at','expires_at']
            text='KEYVALET-READINESS-V1\n'+'\n'.join(str(p[k]) for k in keys)+'\nOPERATIONAL_READY\n'
            p['signature']=f.fixture_sign(text.encode(),int(bad)).decode()
            return p
        reset()
        identity=json.loads(f.fixture_identity(10));check(identity['connection_state']=='CONNECTED_UNVERIFIED')
        check(identity['capabilities']['snapshot_release_v1'] is True)
        check(identity['capabilities']['journal_batch_signature_v1'] is True)
        check(identity['capabilities']['ack_preserves_ready_v1'] is True)
        check('trust' not in identity and 'network' not in identity and 'tls' not in identity)
        check(f.fixture_count()==0 and f.fixture_led(0)==0)
        # The LED poll does fresh OTA reads only after the durable journal gate.
        # No binding operation is submitted by this platform-state fixture.
        reset();f.fixture_poll_gate(1)
        check(f.fixture_count()==0 and f.fixture_boot_reads()==0 and f.fixture_state_reads()==0)
        f.fixture_poll_gate(0)
        with ThreadPoolExecutor(max_workers=4) as pool:
            counts=list(pool.map(lambda _:f.fixture_count(),range(128)))
        check(counts==[0]*128)
        check(f.fixture_boot_reads()==128 and f.fixture_state_reads()==128 and f.fixture_writes()==0)
        if recovery:
            check(begin()['code']=='DISABLED')
            check(send({'type':'diagnostics_begin','protocol_version':1,'request_id':'33'*16})['code']=='NOT_AUTHORIZED')
            check(f.fixture_count()==0 and f.fixture_writes()==0)
            continue
        for gate in (1,2,3,4):
            reset();check(send(proof(begin()))['accepted'])
            f.fixture_poll_gate(gate)
            check(f.fixture_count()==0 and not f.fixture_authorized(10) and f.fixture_writes()==0)
            f.fixture_poll_gate(0)
            check(f.fixture_count()==0) # Returning health never restores an old lease.
        reset();check(send(proof(begin()))['accepted'])
        def concurrent_poll():
            for _ in range(64):
                assert f.fixture_count() in (0,1)
                assert f.fixture_authorized(10) in (0,1)
        def concurrent_revoke():
            for gate in (1,2,3,4)*8:
                f.fixture_poll_gate(gate)
                f.fixture_network(0) # Revoke under the same production mutex.
                f.fixture_poll_gate(0)
                f.fixture_network(1)
        with ThreadPoolExecutor(max_workers=4) as pool:
            tasks=[pool.submit(concurrent_poll) for _ in range(3)]
            tasks.append(pool.submit(concurrent_revoke))
            for task in tasks:task.result()
        check(f.fixture_count()==0 and not f.fixture_authorized(10) and f.fixture_writes()==0)
        reset()
        for field,code in ((0,'DISABLED'),(1,'NOT_ENROLLED'),(2,'NOT_ENROLLED'),
                           (3,'TRUST_UNAVAILABLE'),(4,'SETTINGS_UNAVAILABLE'),(8,'CLOCK_REQUIRED'),(9,'DISABLED'),(11,'AWAITING_CHANNEL_APPROVAL'),(12,'SECURITY_STORAGE_UNAVAILABLE')):
            reset();f.fixture_policy(field);check(begin()['code']==code and f.fixture_count()==0)
        reset()
        c=begin();p=proof(c);r=send(p);check(r['accepted'] and r['code']=='READY' and r['request_id']==p['request_id'])
        check(f.fixture_authorized(10)==1 and f.fixture_count()==1 and f.fixture_led(0)==1)
        check(send(p)['code']=='CHALLENGE_USED' and f.fixture_count()==1)
        for field in ('device_uid','installation_id_sha256','authority_sha256','lifecycle_epoch','authority_epoch','device_policy_revision','origin','session_id','boot_id','challenge','request_id'):
            reset();p=proof(begin());
            if field=='device_uid':p[field]='keyvalet-001122abcdee'
            elif field=='origin':p[field]='https://other.example.com'
            elif field in ('authority_epoch','device_policy_revision'):p[field]='99'
            else:p[field]='f'+p[field][1:]
            check(not send(p)['accepted'] and f.fixture_count()==0)
        reset();p=proof(begin(),True);check(send(p)['code']=='INVALID_SIGNATURE')
        reset();p=proof(begin());f.fixture_advance(30);check(send(p)['code']=='CHALLENGE_EXPIRED')
        reset();p=proof(begin());p['expires_at']=1800000000;check(send(p)['code']=='PROOF_EXPIRED')
        reset();p=proof(begin());p['issued_at']=1800000016;p['expires_at']=1800000070;check(send(p)['code']=='PROOF_EXPIRED')
        reset();p=proof(begin());p['expires_at']=1800000061;check(send(p)['code']=='PROOF_EXPIRED')
        reset();p=proof(begin());p['signature']=f.fixture_sign(b'wrong canonical LF\r\n',0).decode();check(send(p)['code']=='INVALID_SIGNATURE')
        for bad in ('{"type":"readiness_begin","protocol_version":1,"request_id":"'+'11'*16+'","type":"readiness_begin"}',
                    '{"type":"readiness_begin","protocol_version":1,"request_id":"'+'11'*16+'","extra":"x"}',
                    '{"type":"readiness_begin","protocol_version":1e0,"request_id":"'+'11'*16+'"}',
                    '{"type":"readiness_begin","protocol_version":01,"request_id":"'+'11'*16+'"}',
                    '{"type":"readiness_begin","protocol_version":1,"request_id":"\\u0031'+'1'*31+'"}',
                    '{"type":"readiness_begin","protocol_version":1,"request_id":"'+'11'*16+'"} trailing'):
            reset();check(not send(bad)['accepted'])
        reset();begin();check(begin()['code']=='RATE_LIMITED')
        for _ in range(9):r=begin()
        check(r['code']=='RATE_LIMITED')
        reset();old_proof=proof(begin());check(send(old_proof)['accepted']);old=json.loads(f.fixture_identity(10))['session_id']
        f.fixture_disconnect(10);check(f.fixture_count()==0 and f.fixture_led(0)==0)
        check(f.fixture_connect(10,b'https://staff.example.com')==1)
        check(json.loads(f.fixture_identity(10))['session_id']!=old and f.fixture_count()==0)
        check(not send(old_proof)['accepted'] and f.fixture_count()==0)
        reset()
        for fd in range(11,14):check(f.fixture_connect(fd,b'https://staff.example.com')==1)
        check(f.fixture_connect(14,b'https://staff.example.com')==0)
        check(send(proof(begin(10)),10)['accepted']);f.fixture_advance(1)
        p=proof(begin(11));p['signature']=p['signature'];check(send(p,12)['code']!='READY')
        check(send(p,11)['accepted']);check(f.fixture_count()==2)
        f.fixture_disconnect(10);check(f.fixture_count()==1 and f.fixture_led(0)==1)
        f.fixture_disconnect(11);check(f.fixture_count()==0 and f.fixture_led(0)==0)
        reset()
        for fd in range(11,14):check(f.fixture_connect(fd,b'https://staff.example.com')==1)
        for fd in range(10,14):
            f.fixture_advance(1);check(send(proof(begin(fd)),fd)['accepted'])
        check(f.fixture_count()==4 and f.fixture_led(0)==1)
        for fd in range(10,13):f.fixture_disconnect(fd)
        check(f.fixture_count()==1 and f.fixture_led(0)==1)
        f.fixture_disconnect(13);check(f.fixture_count()==0 and f.fixture_led(0)==0)
        for field in range(10):
            reset();check(send(proof(begin()))['accepted']);f.fixture_policy(field)
            check(f.fixture_count()==0 and not f.fixture_authorized(10))
        reset();check(send(proof(begin()))['accepted']);f.fixture_policy(11)
        check(f.fixture_count()==0 and not f.fixture_authorized(10))
        reset();check(send(proof(begin()))['accepted']);f.fixture_policy(12)
        check(f.fixture_count()==0 and not f.fixture_authorized(10))
        reset();check(send(proof(begin()))['accepted']);f.fixture_network(0)
        check(f.fixture_count()==0 and f.fixture_led(0)==1 and f.fixture_led(4)==0)
        f.fixture_network(1);check(f.fixture_count()==0)
        reset();check(send(proof(begin()))['accepted']);f.fixture_revoke();check(f.fixture_count()==0)
        reset();check(send(proof(begin()))['accepted']);f.fixture_advance(60);check(f.fixture_count()==0 and f.fixture_led(0)==0)
        reset();check(send(proof(begin()))['accepted']);f.fixture_clock(-100);f.fixture_advance(60);check(f.fixture_count()==0)
        reset();check(send(proof(begin()))['accepted']);f.fixture_advance(45);renew=proof(begin());renew['signature']='00'*64
        check(not send(renew)['accepted'] and f.fixture_count()==1);f.fixture_advance(15);check(f.fixture_count()==0)
        # A valid renewal extends only this browser's lease, using fresh proof times.
        reset();check(send(proof(begin()))['accepted']);f.fixture_advance(45);renew=proof(begin())
        renew['issued_at']=1800000045;renew['expires_at']=1800000105
        canonical='KEYVALET-READINESS-V1\n'+'\n'.join(str(renew[k]) for k in ['device_uid','installation_id_sha256','lifecycle_epoch','authority_epoch','authority_sha256','device_policy_revision','boot_id','session_id','challenge','origin','authorization_id','issued_at','expires_at'])+'\nOPERATIONAL_READY\n'
        renew['signature']=f.fixture_sign(canonical.encode(),0).decode();check(send(renew)['accepted'])
        f.fixture_advance(16);check(f.fixture_count()==1);f.fixture_advance(44);check(f.fixture_count()==0)
        reset();check(send({'type':'diagnostics_begin','protocol_version':1,'request_id':'33'*16})['code']=='NOT_AUTHORIZED')
        check(send(proof(begin()))['accepted']);meta=send({'type':'diagnostics_begin','protocol_version':1,'request_id':'33'*16})
        check(meta['bytes']<8192 and meta['max_chunk_bytes']==512)
        chunks=[]
        for offset in range(0,meta['bytes'],512):
            r=send({'type':'diagnostics_read','protocol_version':1,'request_id':'44'*16,'snapshot_id':meta['snapshot_id'],'offset':offset,'length':min(512,meta['bytes']-offset)})
            chunks.append(bytes.fromhex(r['hex']))
        data=b''.join(chunks);check(hashlib.sha256(data).hexdigest()==meta['sha256'])
        d=json.loads(data);check(d['device']['device_uid']=='keyvalet-001122abcdef' and d['device']['firmware']=='0.6.0-m6-normal')
        check(d['network']['ipv4']=='192.0.2.28' and d['wss']['ready_clients']==1)
        check(d['network']['clock_valid'] and d['runtime']['available'])
        check(d['runtime']['configuration_revision']=='9' and d['runtime']['outputs_known'])
        reed=d['runtime']['sensors'][0]
        check(reed['state']=='OPEN' and reed['alarm_active'] and reed['silenced'] and reed['alarm_reason']==4)
        check(reed['ack_used']==2 and reed['ack_remaining']==1 and isinstance(reed['silence_until_uptime_ms'],str))
        check(d['runtime']['sensors'][1]['state']=='UNKNOWN')
        check(d['capabilities']['event_schema_version']==1 and d['capabilities']['maintenance_journal'])
        check(d['trust']['authority_sha256']==c['authority_sha256'])
        check(d['tls']['spki_sha256']=='01'*32 and d['tls']['leaf_certificate_sha256']=='02'*32
              and d['tls']['ordered_chain_sha256']=='03'*32)
        check(d['hardware']['actuation_capable'] and d['hardware']['actuation_inhibited'] and d['capabilities']['journal_epoch'])
        check(d['runtime']['inputs_current']) # Fixture channels remain disabled despite READY.
        check(d['hardware']['channel_configuration']=='APPROVED' and d['hardware']['settings_schema']==5 and d['hardware']['settings_revision']=='9')
        check(all(not s['enabled'] and s['configuration_state']=='DISABLED' for s in d['hardware']['sensors'].values()))
        check(not any(x in data.lower() for x in (b'private',b'password',b'begin certificate',b'credential')))
        read={'type':'diagnostics_read','protocol_version':1,'request_id':'44'*16,'snapshot_id':meta['snapshot_id'],'offset':0,'length':10}
        check(send(read)['hex']==send(read)['hex'])
        for offset,length in ((meta['bytes'],1),(0,513),(0,0),(999999,1)):
            check('code' in send(dict(read,offset=offset,length=length)))
        check('code' in send(dict(read,snapshot_id='ff'*16)))
        check(f.fixture_connect(11,b'https://staff.example.com')==1);f.fixture_advance(1);check(send(proof(begin(11)),11)['accepted'])
        check(send(read,11)['code']=='NOT_AUTHORIZED')
        check('snapshot_id' in send({'type':'diagnostics_begin','protocol_version':1,'request_id':'55'*16},11))
        check(f.fixture_connect(12,b'https://staff.example.com')==1);f.fixture_advance(1);check(send(proof(begin(12)),12)['accepted'])
        check(send({'type':'diagnostics_begin','protocol_version':1,'request_id':'55'*16},12)['code']=='BUSY')
        def exchange(frame):
            fd,body=frame
            output=C.create_string_buffer(2048)
            n=f.fixture_exchange(fd,json.dumps(body).encode(),output,len(output))
            assert 0<n<len(output)
            return json.loads(output.value)
        with ThreadPoolExecutor(max_workers=2) as pool:
            responses=list(pool.map(exchange,[(fd,proof(begin(fd))) for fd in (10,11)]))
            check(all(item['accepted'] for item in responses))
            check(f.fixture_count()==3)
            check('hex' in send(read))
        release={'type':'diagnostics_release','protocol_version':1,'request_id':'77'*16,'snapshot_id':meta['snapshot_id']}
        check(send(release,11)['code']=='NOT_AUTHORIZED')
        check(send(dict(release,offset=0))['code']=='MALFORMED')
        check(send(dict(release,snapshot_id='xx'*16))['code']=='MALFORMED')
        check(send(read)['hex']==send(read)['hex'])
        check(send(release)==dict(release,type='diagnostics_result',accepted=True,code='RELEASED'))
        check(send(release)['code']=='SNAPSHOT_EXPIRED_OR_UNKNOWN')
        f.fixture_advance(1)
        replacement=send({'type':'diagnostics_begin','protocol_version':1,'request_id':'55'*16},12)
        check(replacement['snapshot_id']!=meta['snapshot_id'])
        check(send(release,12)['code']=='SNAPSHOT_EXPIRED_OR_UNKNOWN')
        check('hex' in send(dict(read,snapshot_id=replacement['snapshot_id']),12))
        f.fixture_disconnect(12)
        check(send(dict(release,snapshot_id=replacement['snapshot_id']),12)['code']=='NOT_AUTHORIZED')
        check(send(proof(begin(11),authorization='ab'*16),11)['accepted'])
        check('snapshot_id' in send({'type':'diagnostics_begin','protocol_version':1,'request_id':'55'*16},11))
        meta=send({'type':'diagnostics_begin','protocol_version':1,'request_id':'33'*16})
        read['snapshot_id']=meta['snapshot_id']
        f.fixture_advance(30);check(send(read)['code']=='SNAPSHOT_EXPIRED_OR_UNKNOWN')
        check(send(dict(release,snapshot_id=meta['snapshot_id']))['code']=='SNAPSHOT_EXPIRED_OR_UNKNOWN')
        f.fixture_network(0);d=json.loads(f.fixture_disconnected_diagnostics());check(d['network']['ipv4'] is None)
        # A policy change destroys old snapshots even if a new proof deliberately
        # reuses the authorization ID on the still-open connection.
        reset();check(send(proof(begin()))['accepted'])
        meta=send({'type':'diagnostics_begin','protocol_version':1,'request_id':'33'*16})
        f.fixture_policy(0);check(f.fixture_count()==0);f.fixture_policy(10);f.fixture_advance(1)
        check(send(proof(begin()))['accepted'])
        check(send(dict(read,snapshot_id=meta['snapshot_id']))['code']=='SNAPSHOT_EXPIRED_OR_UNKNOWN')
        check(f.fixture_writes()==0)
        for allowed_allocations in range(100):check(f.fixture_capture_failure(allowed_allocations)<0)
        check(f.fixture_snapshot_oversize()==1)
print(f'PASS READINESS/diagnostics: {checks} assertions, real P-256 and JSON, normal/recovery service, leases, LED and snapshots')
