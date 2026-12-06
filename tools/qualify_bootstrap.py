#!/usr/bin/env python3
"""Two clean source checkouts, independent IDF builds and immutable local packages.

Never connects to a device, signs a request or grants installation approval.
Source checkouts and logs are retained for independent review.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
from bootstrap_provenance import run, canonical
from package_bootstrap import package
from m6_bootstrap_installer import load_package


def qualify(source,output,release,factory=False):
    source=source.resolve();output=output.resolve()
    if run(source,'status','--porcelain=v1','--untracked-files=all'):
        raise ValueError('Qualification requires a clean reviewed source checkpoint')
    if output.exists():
        raise ValueError('Output must be new; never overwrite qualification evidence')
    if not shutil.which('idf.py') or not os.environ.get('IDF_PATH'):
        raise ValueError('Source the pinned ESP-IDF v5.5.5 export.sh before qualification')
    revision=run(source,'rev-parse','HEAD')
    output.mkdir(parents=True)
    packages=[]
    for repeat in ('a','b'):
        snapshot=output/f'source-{repeat}'
        subprocess.run(['git','-C',str(source),'worktree','add','--detach',str(snapshot),revision],check=True)
        builds={}
        for variant in ('normal','recovery'):
            build=output/f'build-{repeat}-{variant}';builds[variant]=build
            defaults='sdkconfig.defaults;sdkconfig.m6.defaults'
            if variant=='recovery':defaults+=';sdkconfig.m6-recovery.defaults'
            args=['idf.py','-C',str(snapshot),'-B',str(build),
                  '-DSDKCONFIG='+str(output/f'{repeat}-{variant}.sdkconfig'),
                  '-DSDKCONFIG_DEFAULTS='+defaults,'-DPROJECT_VER=0.6.0-m6-'+variant,'build']
            logfile=output/f'build-{repeat}-{variant}.log'
            print(f'BUILD {repeat} {variant}: {logfile}',flush=True)
            with logfile.open('x') as log:
                subprocess.run(args,stdout=log,stderr=subprocess.STDOUT,check=True,
                               env=dict(os.environ,IDF_COMPONENT_MANAGER='0'))
            print(f'BUILD OK {repeat} {variant}',flush=True)
        destination=output/f'package-{repeat}'
        if factory:
            from package_factory import package as factory_package, load_package as load_factory
            factory_package(builds['normal'],builds['recovery'],destination,release)
            load_factory(destination)
        else:
            package(builds['normal'],builds['recovery'],destination,release)
            load_package(destination)
        packages.append(destination)
    names={p.name for p in packages[0].iterdir()}
    if names!={p.name for p in packages[1].iterdir()}:
        raise ValueError('Independent packages have different file sets')
    hashes={}
    for name in sorted(names):
        first=(packages[0]/name).read_bytes();second=(packages[1]/name).read_bytes()
        if first!=second:
            raise ValueError(f'Independent build/package mismatch: {name}; stop before installation approval')
        hashes[name]=hashlib.sha256(first).hexdigest()
    record={'schema':'keyvalet-factory-qualification-v1' if factory else 'keyvalet-bootstrap-qualification-v1','source_commit':revision,
            'independent_builds':2,'identical_package_files':hashes,
            'installation_authorized':False,'hardware_qualified':False}
    (output/'qualification.json').write_bytes(canonical(record))
    print(json.dumps(record,indent=2))
    return record


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source',type=Path,default=Path(__file__).resolve().parents[1])
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--release-id',required=True)
    args=parser.parse_args()
    try:qualify(args.source,args.output,args.release_id)
    except (ValueError,OSError,subprocess.CalledProcessError) as error:
        parser.exit(1,f'STOP: {error}\n')
