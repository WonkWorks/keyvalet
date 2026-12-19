"""Offline factory contract and actual pinned SDK boot-selection tests."""
import binascii
import copy
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import package_factory as factory
from bootstrap_provenance import canonical
from maintenance_manifest import capability
from host_dependencies import sdk
from m6_factory_usb import canonical as enrollment_canonical, verify_startup, Device

def function(source, signature):
    start=source.index(signature)
    # SDK uses conditional compilation around alternate opening branches;
    # top-level closing braces are unindented in these audited functions.
    return source[start:source.index('\n}',start)+2]

class Factory(unittest.TestCase):
    def test_sdk_boot_and_production_health(self):
        idf=sdk(); common=(idf/'components/bootloader_support/src/bootloader_common_loader.c').read_text()
        utility=(idf/'components/bootloader_support/src/bootloader_utility.c').read_text()
        code=r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <inttypes.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <stdatomic.h>
#include "journal_format.h"
static unsigned maintenance_facts;
static void keyvalet_journal_post(keyvalet_event_type_t type,uint16_t flags,uint32_t detail,uint64_t context,uint32_t value){
    assert(type==KEYVALET_EVENT_MAINTENANCE_OUTCOME&&!flags&&!context);
    assert((maintenance_facts==0&&detail==0&&value==2)||(maintenance_facts==1&&detail==1&&value==1));
    ++maintenance_facts;
}
#define CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE 1
#define ESP_LOGD(...) ((void)0)
#define ESP_LOGI(...) ((void)0)
#define ESP_LOGE(...) ((void)0)
#define MAX(a,b) ((a)>(b)?(a):(b))
#define MIN(a,b) ((a)<(b)?(a):(b))
#define ESP_OK 0
#define ESP_ERR_INVALID_STATE -1
#define FACTORY_INDEX -1
#define INVALID_INDEX -99
typedef int esp_err_t;
typedef enum {ESP_OTA_IMG_NEW,ESP_OTA_IMG_PENDING_VERIFY,ESP_OTA_IMG_VALID,ESP_OTA_IMG_INVALID,ESP_OTA_IMG_ABORTED,ESP_OTA_IMG_UNDEFINED=-1} esp_ota_img_states_t;
typedef struct {uint32_t ota_seq;uint8_t label[20];uint32_t ota_state,crc;} esp_ota_select_entry_t;
typedef struct {unsigned offset,size;} esp_partition_pos_t;
typedef struct {esp_partition_pos_t ota_info,factory;unsigned app_count;} bootloader_state_t;
typedef struct {bool security,settings,journal,replay,tls,controller,outputs_inactive,compatible,recovery;} keyvalet_trial_health_t;
static esp_ota_select_entry_t disk[2];static bool ota_has_initial_contents;static atomic_bool s_local_health_confirmed;static int running;
static uint32_t esp_rom_crc32_le(uint32_t seed,const uint8_t *bytes,unsigned n){uint32_t crc=~seed;while(n--){crc^=*bytes++;for(int b=0;b<8;b++)crc=(crc>>1)^((crc&1)?0xedb88320:0);}return ~crc;}
static bool esp_flash_encryption_enabled(void){return false;}
static esp_err_t bootloader_common_read_otadata(const esp_partition_pos_t *p,esp_ota_select_entry_t out[2]){(void)p;memcpy(out,disk,sizeof(disk));return ESP_OK;}
static esp_err_t write_otadata(esp_ota_select_entry_t *p,unsigned address,bool encrypted){(void)encrypted;disk[(address-0xd000)/4096]=*p;return ESP_OK;}
#define FLASH_SECTOR_SIZE 4096
static const void *esp_ota_get_running_partition(void){return &running;}
static esp_err_t esp_ota_get_state_partition(const void *p,esp_ota_img_states_t *state){(void)p;*state=disk[running].ota_state;return ESP_OK;}
static esp_err_t esp_ota_mark_app_valid_cancel_rollback(void){disk[running].ota_state=ESP_OTA_IMG_VALID;return ESP_OK;}
int bootloader_common_select_otadata(const esp_ota_select_entry_t *,bool *,bool);
'''
        for signature in ('uint32_t bootloader_common_ota_select_crc(', 'bool bootloader_common_ota_select_invalid(',
                          'bool bootloader_common_ota_select_valid(', 'int bootloader_common_get_active_otadata(',
                          'int bootloader_common_select_otadata('): code+='\n'+function(common,signature)
        code+='\n'+function(utility,'int bootloader_utility_get_selected_boot_partition(')
        bootstrap=(ROOT/'main/bootstrap.c').read_text()
        for signature in ('bool keyvalet_trial_health_valid(', 'esp_err_t keyvalet_trial_confirm('): code+='\n'+function(bootstrap,signature)
        code+=r'''
int main(int argc,char **argv){assert(argc==2);uint8_t initial[8192];FILE *file=fopen(argv[1],"rb");assert(file&&fread(initial,1,sizeof(initial),file)==sizeof(initial));fclose(file);
 memcpy(&disk[0],initial,32);memcpy(&disk[1],initial+4096,32);
 assert(disk[0].ota_seq==1&&disk[0].ota_state==ESP_OTA_IMG_VALID&&disk[0].crc==bootloader_common_ota_select_crc(&disk[0]));
 assert(disk[1].ota_seq==2&&disk[1].ota_state==ESP_OTA_IMG_NEW&&disk[1].crc==bootloader_common_ota_select_crc(&disk[1]));
 bootloader_state_t bs={.ota_info={0xd000,8192},.app_count=2};
 assert(bootloader_utility_get_selected_boot_partition(&bs)==1&&disk[1].ota_state==ESP_OTA_IMG_PENDING_VERIFY);
 running=1;keyvalet_trial_health_t health={true,true,true,true,true,true,true,true,false};
 health.tls=false;assert(keyvalet_trial_confirm(&health)!=ESP_OK&&!s_local_health_confirmed);
 assert(bootloader_utility_get_selected_boot_partition(&bs)==0&&disk[1].ota_state==ESP_OTA_IMG_ABORTED);
 disk[1].ota_state=ESP_OTA_IMG_NEW;assert(bootloader_utility_get_selected_boot_partition(&bs)==1);health.tls=true;
 assert(keyvalet_trial_confirm(&health)==ESP_OK&&s_local_health_confirmed&&disk[1].ota_state==ESP_OTA_IMG_VALID);
 assert(bootloader_utility_get_selected_boot_partition(&bs)==1);
 disk[1].crc^=1;assert(bootloader_utility_get_selected_boot_partition(&bs)==0);assert(maintenance_facts==2);return 0;}
'''
        with tempfile.TemporaryDirectory() as temporary:
            source=Path(temporary)/'sdk.c';binary=Path(temporary)/'sdk';source.write_text(code)
            subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-I'+str(ROOT/'main'),str(source),'-o',str(binary)],check=True)
            data=Path(temporary)/'otadata.bin';data.write_bytes(factory.initial_otadata())
            subprocess.run([str(binary),str(data)],check=True)

    def test_metadata(self):
        data=factory.initial_otadata();self.assertEqual(len(data),8192)
        for at,seq,state in ((0,1,2),(4096,2,0)):
            self.assertEqual(struct.unpack_from('<I',data,at)[0],seq)
            self.assertEqual(data[at+4:at+24],b'\xff'*20)
            self.assertEqual(struct.unpack_from('<II',data,at+24),(state,binascii.crc32(struct.pack('<I',seq),0xffffffff)&0xffffffff))
            self.assertEqual(data[at+32:at+4096],b'\xff'*4064)

    def test_packages_and_rejections(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);builds={}
            table=(ROOT/'releases/keyvalet-m11c-p0-closeout-be41564249ab/partition-table.bin').read_bytes()
            for variant in ('normal','recovery'):
                build=root/variant;build.mkdir();(build/'partition_table').mkdir()
                (build/'partition_table/partition-table.bin').write_bytes(table)
                (build/'keyvalet.bin').write_bytes(factory.CAPABILITY+factory.NETWORK_CAPABILITY+capability(variant=='recovery')+variant.encode())
                (build/'boot.bin').write_bytes(b'bootloader');builds[variant]=build
            def capture(build,variant):
                return dict(source_commit='a'*40,source_tree='b'*40,idf_commit='c'*40,mbedtls_commit='d'*40,
                    embedded_identity='a'*12+'-clean-'+('production' if variant=='normal' else 'recovery'),
                    idf_version='v5.5.5',compiler='fixture',esptool_version='4.12.0',elf_sha256='e'*64,
                    configuration_sha256='f'*64,bootloader_configuration_sha256='1'*64,
                    application_sha256=factory.sha((build/'keyvalet.bin').read_bytes()),bootloader_sha256=factory.sha(b'bootloader'))
            with patch.object(factory,'inspect',side_effect=lambda b,v:(b/'keyvalet.bin',b/'boot.bin')),patch.object(factory,'capture',side_effect=capture),patch.object(factory,'load_package'):
                for repeat in ('a','b'): factory.package(builds['normal'],builds['recovery'],root/repeat,'keyvalet-v0.6.0-dev-factory1')
                a={p.name:p.read_bytes() for p in (root/'a').iterdir()};b={p.name:p.read_bytes() for p in (root/'b').iterdir()};self.assertEqual(a,b)
                release=json.loads(a['release.json']);factory.validate_assets(a,release)
                for field,value in [('flash_bytes',4194304),('bootloader_rollback',False),('maintenance_state_format',1),('network_usb_protocol','obsolete')]:
                    bad=copy.deepcopy(release);bad[field]=value
                    with self.subTest(field=field),self.assertRaises(ValueError): factory.validate_assets(a,bad)
                missing=dict(a);image_name='keyvalet-m6-normal.bin'
                missing[image_name]=missing[image_name].replace(factory.NETWORK_CAPABILITY,b'X'+factory.NETWORK_CAPABILITY[1:])
                bad=copy.deepcopy(release);bad['files'][image_name]['sha256']=factory.sha(missing[image_name])
                with self.assertRaisesRegex(ValueError,'IPv4 USB capability'): factory.validate_assets(missing,bad)
                for kind in ('offset','erase_end','bytes'):
                    bad=copy.deepcopy(release);bad['programming_plan'][3][kind]+=4096
                    with self.subTest(kind=kind),self.assertRaises(ValueError): factory.validate_assets(a,bad)
                for name in ('keyvalet-m6-normal.bin','ota-data-factory.bin','partition-table.bin','normal.ota.manifest'):
                    bad=dict(a);bad[name]=bad[name][:-1]+bytes([bad[name][-1]^1])
                    with self.subTest(name=name),self.assertRaises(ValueError): factory.validate_assets(bad,release)
                bad=dict(a);bad['private-key.pem']=b'fixture'
                with self.assertRaises(ValueError):factory.validate_assets(bad,release)
                with self.assertRaises(ValueError):factory.package(builds['normal'],builds['recovery'],root/'a','release')
                # Dev2 adds only public pair metadata, preserving legacy assets
                # and refusing a mixed legacy/extension image set.
                from maintenance_pair import capability as dual_capability
                for variant in ('normal','recovery'):
                    path=builds[variant]/'keyvalet.bin'
                    path.write_bytes(path.read_bytes()+dual_capability(variant=='recovery'))
                factory.package(builds['normal'],builds['recovery'],root/'dev2','keyvalet-v0.7.0-dev2-test')
                dual={p.name:p.read_bytes() for p in (root/'dev2').iterdir()}
                self.assertIn('pair.json',dual);factory.validate_assets(dual,json.loads(dual['release.json']))
                missing=dict(dual);del missing['pair.json']
                with self.assertRaises(ValueError):factory.validate_assets(missing,json.loads(dual['release.json']))
                path=builds['recovery']/'keyvalet.bin';path.write_bytes(path.read_bytes()[:-32])
                with self.assertRaises(ValueError):factory.package(builds['normal'],builds['recovery'],root/'mixed','mixed')

    def test_canonical_and_startup(self):
        request=b'\x01\x01'+bytes(418)
        self.assertEqual(enrollment_canonical(request,'1'*32,'2'*64),f'KEYVALET-FRESH-ENROLL-V1\nFRESH\n{request.hex()}\n'+ '1'*32+'\n'+'2'*64+'\n')
        with self.assertRaises(ValueError):enrollment_canonical(b'\x01\x02'+bytes(418),'1'*32,'2'*64)
        metadata={'files':{'keyvalet-m6-normal.bin':{'sha256':'a'*64,'bytes':128}}}
        status=dict(uid='keyvalet-001122334455',variant='normal',offset=0x290000,image_sha256='a'*64,image_bytes=128,
            image_verified=True,boot_health=True,ota_state=2,trust='FRESH',enabled=False,actuation_inhibited=True,reboot_required=False,boot='1'*32)
        verify_startup(status,metadata,status['uid'])
        operational_metadata=dict(metadata,actuation_inhibited=False)
        with self.assertRaises(ValueError):verify_startup(status,operational_metadata,status['uid'])
        verify_startup(dict(status,actuation_inhibited=False),operational_metadata,status['uid'])
        for field,value in [('variant','recovery'),('offset',0x10000),('boot_health',False),('ota_state',1),('trust','RELEASED'),('enabled',True),('reboot_required',True),('image_sha256','b'*64)]:
            bad=dict(status);bad[field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):verify_startup(bad,metadata,status['uid'])

    def test_host_status_codec(self):
        class Fake(Device):
            def __init__(self,fault=None): self.fault=fault;self.reads=0
            def rpc(self,body):
                if body[0]==0:
                    nonce=body[1:].hex() if self.fault!='nonce' else 'f'*64
                    self.data=json.dumps({'protocol':'FACTORY-USB-V1','nonce':nonce,'padding':'x'*220}).encode()
                    return ['FACTORY-USB-V1',str(len(self.data)),factory.sha(self.data)]
                self.reads+=1;offset,count=struct.unpack('<HB',body[1:]);data=self.data[offset:offset+count]
                if self.fault=='corrupt':data=bytes([data[0]^1])+data[1:]
                if self.fault=='length':data=data[:-1]
                return [data.hex()]
        good=Fake();self.assertEqual(good.status(bytes([1])*32)['nonce'],'01'*32);self.assertGreater(good.reads,1)
        for fault in ('nonce','corrupt','length'):
            with self.subTest(fault=fault),self.assertRaises(ValueError):Fake(fault).status(bytes([1])*32)

    def test_real_candidate_when_supplied(self):
        path=os.environ.get('KEYVALET_FACTORY_PACKAGE')
        if path: factory.load_package(Path(path))
        else: self.skipTest('Candidate builds checked after source checkpoint preparation')

if __name__=='__main__':unittest.main()
