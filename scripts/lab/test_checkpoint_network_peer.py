import json
from pathlib import Path
import unittest
from checkpoint_network_peer import verify


class PeerProofTests(unittest.TestCase):
    def setUp(self):
        self.machines = [dict(id=str(i)*32, operation_id=str(i)*32, current_operation_id=str(i+2)*32) for i in (1, 2)]
        self.calls = []
        self.counts = {}
        self.drift = False
        self.no_drop = False

    def read(self, path):
        operation = path.name.split('.')[0]
        slot = int(operation[0])-2
        if path.parent.name == 'persistent-network':
            return dict(id=operation, namespace='ac-persistent-'+operation, slot=slot), 'a'*64
        return dict(operation_id=operation, network_mode='restricted_ipv4_egress', network_claim_sha256='a'*64), 'b'*64

    def execute(self, args, **kw):
        self.calls.append((args, kw))
        if args[0] == '/usr/sbin/ip':
            slot = int(kw['machine_id'][0])
            return json.dumps([dict(addr_info=[dict(family='inet',local=f'10.252.0.{slot*4+2 if not self.drift else 99}')])])
        return ''

    def count(self, operation):
        self.counts[operation] = self.counts.get(operation, 0) + (0 if self.no_drop else 1)
        return self.counts[operation]

    def runproof(self):
        return verify(workspace='/owned',machines=self.machines,execute=self.execute,read=self.read,count=self.count)

    def test_two_actual_peers_with_positive_and_counter_controls(self):
        result=self.runproof()
        self.assertTrue(result['bidirectional_peer_denied'])
        denies=[args for args, _ in self.calls if args[0]=='/bin/sh']
        self.assertEqual([a[-1] for a in denies], ['10.252.0.10','10.252.0.6'])
        self.assertEqual(len([a for a,_ in self.calls if a[:2]==['/bin/busybox','ping']]),2)
        self.assertTrue(all(d['private_drops_after']>d['private_drops_before'] for d in result['directions']))

    def test_connection_failure_without_policy_counter_is_not_denial(self):
        self.no_drop=True
        with self.assertRaisesRegex(RuntimeError,'counter increment'): self.runproof()

    def test_guest_address_drift_refuses_probe(self):
        self.drift=True
        with self.assertRaisesRegex(RuntimeError,'address differs'): self.runproof()
        self.assertFalse(any(a[0]=='/bin/sh' for a,_ in self.calls))

    def test_authenticated_exec_failure_propagates(self):
        def fail(*args,**kwargs): raise RuntimeError('exec failed')
        with self.assertRaisesRegex(RuntimeError,'exec failed'):
            verify(workspace='/owned',machines=self.machines,execute=fail,read=self.read,count=self.count)

    def test_foreign_claim_refuses(self):
        def bad(path):
            value,digest=self.read(path)
            if path.parent.name=='persistent-network': value['id']='f'*32
            return value,digest
        with self.assertRaisesRegex(RuntimeError,'ownership differs'):
            verify(workspace='/owned',machines=self.machines,execute=self.execute,read=bad,count=self.count)

if __name__=='__main__': unittest.main()
