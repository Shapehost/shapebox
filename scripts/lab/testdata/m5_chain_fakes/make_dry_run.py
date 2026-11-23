#!/usr/bin/python3 -I
"""Build a dry-run directory for scripts/lab/m5_transition_chain.py (G14).

  /usr/bin/python3 -I scripts/lab/testdata/m5_chain_fakes/make_dry_run.py <new dir> [--fake-clock]

Creates <new dir> (0700) with copies of the fakes, a happy-path scenario.json,
the recorded inputs of the earlier phases (E.4 source selection, H.1/H.2
outputs, the I.1 policy files, two W3 delivery outputs) and chain.json, then
prints the driver commands. Every value is synthetic; nothing here reaches a
network, lab02 or a CP. With --fake-clock the fakes advance a fake clock file
(the tests use it); without, the dry run uses the Mac clock and returns at once.
"""
import json
import os
from pathlib import Path
import shutil
import sys

FAKES = Path(__file__).resolve().parent
LAB = FAKES.parents[1]
T0 = 1795168800.0   # 2026-11-20T10:00:00Z

IDS = {
    'checkpoint': '1' * 31 + 'a', 'node': '2' * 31 + 'b', 'source_challenge': '3' * 31 + 'c', 'target_challenge': '4' * 31 + 'd',
    'older_challenge': '5' * 31 + 'e', 'preparation': '6' * 31 + 'f', 'operation': '7' * 31 + 'a', 'policy': '8' * 31 + 'b',
    'source_generation': 'a1' * 32, 'target_generation': 'b2' * 32, 'command_sha': 'c3' * 32, 'evidence_sha': 'd4' * 32,
    'policy_sha': 'e5' * 32, 'owner': '9' * 31 + 'c',
}
HELPER_A, HELPER_B, NODE_UNIT_B = 'a' * 63 + '1', 'b' * 63 + '2', 'c' * 63 + '3'
DT = '0123abcd' + 'e' * 56


def iso(t):
    import time
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(t))


def write(path, text, mode=0o600):
    path.write_text(text)
    os.chmod(str(path), mode)
    return str(path)


def build(root, fake_clock=True, scenario=None, config=None, w3_wall_ms=(2850, 2990), launch_allowance_s=180):
    root = Path(root)
    root.mkdir(mode=0o700)
    root = Path(os.path.realpath(str(root)))
    fakes = root / 'fakes'
    fakes.mkdir(mode=0o700)
    for name in ('fake_lab.py', 'fake_qga.py', 'fake_upload.py', 'fake_vmctl'):
        shutil.copyfile(str(FAKES / name), str(fakes / name))
    vm = fakes / 'fake_vmctl'
    vm.write_text('#!%s -I\n' % sys.executable + vm.read_text().split('\n', 1)[1])
    os.chmod(str(vm), 0o700)
    clock = root / 'clock'
    if fake_clock:
        clock.write_text(repr(T0))
    sc = {'ids': IDS, 'project': 'm5-target', 'machine': '9' * 31 + 'c', 'helper_b': HELPER_B, 'node_unit_b': NODE_UNIT_B,
          'boot_id': 'd7a1d856-0f6c-4926-9782-064907e41b68', 'delivery_tool_sha256': DT, 'delivery_day': '20261119',
          'provenance': {IDS['source_challenge']: 'f1' * 32, IDS['target_challenge']: 'f2' * 32, IDS['older_challenge']: 'f3' * 32},
          'durations': {'checkpoint': 1, 'observe': 4, 'upload': 2, 'evidence': 9, 'prepare': 1, 'accept': 9, 'admit': 1,
                        'hash': 0, 'launch': 40},
          'observe': {'age_s': 30}, 'behave': {}, 'hang_s': 30}
    if fake_clock:
        sc['clock_file'] = str(clock)
    for k, v in (scenario or {}).items():
        if isinstance(v, dict) and isinstance(sc.get(k), dict):
            sc[k] = dict(sc[k], **v)
        else:
            sc[k] = v
    write(fakes / 'scenario.json', json.dumps(sc, indent=1))
    rec = root / 'recorded'
    rec.mkdir(mode=0o700)
    now = T0 if fake_clock else __import__('time').time()
    policy = {'version': 1, 'policy_id': IDS['policy'], 'contract': 'same-boot-helper-cgroup-v1', 'source_helper_sha256': HELPER_A,
              'target_helper_sha256': HELPER_B, 'audit_evidence_sha256': '9a' * 32, 'allow_cgroup_recreation': True,
              'not_before': iso(now - 3600), 'expires_at': iso(now + 7200)}
    cfg = {
        'version': 1, 'vmctl': str(vm), 'qga': str(fakes / 'fake_qga.py'), 'upload': str(fakes / 'fake_upload.py'),
        'origin': 'https://cp.dry-run.invalid:18443', 'ca_file': write(rec / 'server-ca.pem', 'dry run\n'),
        'admin_state_dir': str(rec), 'project': sc['project'], 'machine': sc['machine'], 'checkpoint': IDS['checkpoint'],
        'boot_id': sc['boot_id'], 'helper_b': HELPER_B, 'artifact_policy_id': '0b' * 16, 'delivery_tool_sha256': DT,
        'delivery_day': sc['delivery_day'],
        'policy_input': write(rec / 'policy-input.json', json.dumps({'pool': 'lab', 'policy': policy})),
        'policy_response': write(rec / 'policy-response.json', json.dumps({'policy_id': IDS['policy'], 'policy_sha256': IDS['policy_sha'],
                                                                           'execution_authorized': False})),
        'source_selection_output': write(rec / 'observe-qualification-e4.txt',
                                         'checkpoint_store checkpoint=%s owner=%s layout=fleet source=discovered\n'
                                         'manifest checkpoint_matches=yes sha256=%s created_at=x source_node_generation=%s\n'
                                         'manifest_owner disk_owner_operation_id=%s store_owner_matches=yes\n'
                                         'source_candidates=1\nsource_challenge_id=%s source_provenance_sha256=%s '
                                         'completed_at=x accepted_at=y lane_helper=%s\nsource_preflight=%s\n'
                                         % (IDS['checkpoint'], IDS['owner'], '0f' * 32, '0e' * 32, IDS['owner'], IDS['source_challenge'],
                                            'f1' * 32, HELPER_A, '5a' * 32)),
        'handoff_stage_output': write(rec / 'hstage-seal.txt', 'config_valid=true\nvalidate_exit=0\ntarget_node_unit_sha256=%s\n'
                                      'handoff_config_sha256=%s\nhandoff_stage_sealed\n' % (NODE_UNIT_B, '7c' * 32)),
        'handoff_run_output': write(rec / 'handoff-run.txt', 'receipt_stage=completed\nnode_unit_sha256=%s\ntool_exit=0\n' % NODE_UNIT_B),
        'w3_delivery_outputs': [write(rec / ('deliver-%s.txt' % n), 'delivery_wall_ms=%d\nnode_receipt=typed\ndelivery_pass=true\ntool_exit=0\n' % w)
                                for n, w in zip(('retire', 'dispose', 'extra'), w3_wall_ms)],
        'launch_allowance_s': launch_allowance_s,
    }
    for k in ('vmctl', 'qga', 'upload'):
        cfg[k + '_sha256'] = __import__('hashlib').sha256(Path(cfg[k]).read_bytes()).hexdigest()
    cfg.update(config or {})
    write(root / 'chain.json', json.dumps(cfg, indent=1))
    return {'root': root, 'fakes': fakes, 'config': root / 'chain.json', 'clock': clock if fake_clock else None,
            'work': root / 'work', 'scenario': sc, 'calls': fakes / 'calls.jsonl'}


def main(argv):
    if len(argv) not in (1, 2) or len(argv) == 2 and argv[1] != '--fake-clock':
        print(__doc__)
        return 2
    b = build(argv[0], fake_clock=len(argv) == 2)
    drv = LAB / 'm5_transition_chain.py'
    extra = ' --clock-file %s' % b['clock'] if b['clock'] else ''
    print('/usr/bin/python3 -I %s check --dry-run --config %s%s' % (drv, b['config'], extra))
    print('/usr/bin/python3 -I %s run --dry-run --config %s --work-root %s --gate h6e%s' % (drv, b['config'], b['work'], extra))
    print('/usr/bin/python3 -I %s status --work-root %s' % (drv, b['work']))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
