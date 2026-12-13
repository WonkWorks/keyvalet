"""Cross-binary power-cut matrix. Uses only temporary synthetic NVS/flash files."""
import os
from pathlib import Path
import shutil
import subprocess
import sys


def run(binaries, work):
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
    from maintenance_pair import decode_status
    state = work/'dual-state'
    cases = 0

    def step(name, recovery=False, cut=None, key=None, occurrence=1, code=0):
        nonlocal cases
        env = dict(os.environ, KEYVALET_DUAL_STEP=name, KEYVALET_DUAL_STATE=str(state))
        if cut:
            env['KEYVALET_DUAL_CUT'] = cut
        if key:
            env['KEYVALET_DUAL_COMMIT_KEY'] = key
            env['KEYVALET_DUAL_COMMIT_N'] = str(occurrence)
        result = subprocess.run([str(binaries[recovery])], env=env, capture_output=True, text=True)
        assert result.returncode == code, (name, cut, key, result.returncode, result.stdout, result.stderr)
        for line in result.stdout.splitlines():
            if line.startswith('PASS Factory2 startup:'):
                print(line)
            if line.startswith('DUAL_STATUS '):
                status = decode_status(bytes.fromhex(line.split()[1]))
                assert status['healthy']
        cases += 1

    def snapshot(name):
        p = work/name
        shutil.copyfile(state, p)
        return p

    def restore(p):
        shutil.copyfile(p, state)

    # Accepted Factory2 baseline, no bind or pair transaction. Use the actual
    # authorization/staging/activation paths before the separate-process boot.
    step('factory2-init'); step('enter'); step('factory2-boot', True)
    step('legacy-stage', True); step('legacy-activate', True); step('factory2-boot')
    step('init'); step('inspect'); step('denied'); step('wrong-role'); step('begin')
    begun = snapshot('begun')
    step('release-blocked')
    step('stage'); staged = snapshot('staged')
    step('activate'); step('boot', True); step('return', True); step('boot'); step('complete'); step('inspect')
    complete = snapshot('complete')
    step('rotated');restore(complete);step('owner-mismatch');restore(complete)
    # Initial M6-compatible normal path, including an unconfirmed normal trial.
    step('init'); step('enter'); step('boot', True); legacy_recovery = snapshot('legacy-recovery')
    step('legacy-stage', True); step('legacy-activate', True); step('unconfirmed'); step('boot', True)
    step('legacy-stage', True); step('legacy-activate', True); step('boot'); step('begin')
    # The legacy writer retains the sole bootable recovery through normal erase.
    for cut in ('before-erase', 'mid-erase', 'after-erase', 'before-chunk', 'after-chunk'):
        restore(legacy_recovery); step('legacy-stage', True, cut=cut, code=75); step('inspect', True); step('legacy-stage', True)
    # Recovery trial not confirmed: next boot returns to confirmed normal;
    # no completion is allowed until a new recovery trial succeeds.
    restore(staged); step('activate'); step('unconfirmed', True); step('boot'); step('denied')
    step('stage'); step('activate'); step('boot', True); step('return', True); step('boot'); step('complete')
    # Return-to-normal is also a real trial. Failure leaves confirmed recovery,
    # from which only a newly signed, fixed-image return can be requested.
    restore(staged); step('activate'); step('boot', True); step('return', True)
    step('unconfirmed'); step('boot', True); step('return', True); step('boot'); step('complete')
    # No background selection/transfer after process death. The active normal
    # remains available through target erase, partial chunks and STAGED cuts.
    for cut in ('before-erase', 'mid-erase', 'after-erase', 'before-chunk', 'after-chunk'):
        restore(begun); step('stage', cut=cut, code=75); step('inspect'); step('stage')
    restore(begun); step('stage-corrupt'); step('stage')
    # Each mirror commit, including first-generation cuts and repair-before-
    # advance commits. An uncertain proof is reconciled, never resent.
    step('init'); before_begin = snapshot('before-begin')
    for key in ('pair0', 'pair1'):
        for cut in ('before-commit', 'after-commit'):
            restore(before_begin); step('begin', cut=cut, key=key, code=75); step('inspect')
    for cut in ('before-selection', 'after-selection'):
        restore(staged); step('activate', cut=cut, code=75)
        if cut == 'before-selection':
            step('inspect'); step('activate')
        step('boot', True); step('return', True); step('boot'); step('complete')
    restore(staged); step('activate'); step('boot', True); recovery_boot = snapshot('recovery-boot')
    for key in ('pair0', 'pair1'):
        for occurrence in (1, 2):
            for cut in ('before-commit', 'after-commit'):
                restore(recovery_boot); step('return', True, cut=cut, key=key, occurrence=occurrence, code=75)
                step('inspect', True); step('return', True); step('boot'); step('complete')
    restore(recovery_boot); step('return', True); step('boot'); before_complete = snapshot('before-complete')
    for key in ('pair0', 'pair1'):
        for occurrence in (1, 2):
            for cut in ('before-commit', 'after-commit'):
                restore(before_complete); step('complete', cut=cut, key=key, occurrence=occurrence, code=75)
                step('inspect')
    restore(complete); step('corrupt'); step('corrupt-inspect')
    print(f'PASS dual-image cross-binary update/power-cut/preservation matrix: {cases} process checks', flush=True)
