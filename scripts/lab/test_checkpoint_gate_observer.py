import json
import os
from pathlib import Path
import signal
import struct
import tempfile
import unittest
from unittest.mock import patch, Mock

import checkpoint_gate_observer as gate


class GateTests(unittest.TestCase):
    def workload(self, *, sequence=7, inode='91', state='02', tx='00000001', timer='01'):
        stat = '22 (lab client) ' + ' '.join(['S'] + ['0'] * 18 + ['123'])
        progress = dict(pid=22, sequence=sequence, run_id='a'*32, pinned_ipv4='8.8.8.8', receipt={})
        return ('12.3 0\n' + stat + '\n\n--TCP--\nheader\n'
                f'0: 00000000:1234 08080808:0050 {state} {tx}:00000000 {timer}:00000001 00000000 0 0 {inode}\n'
                '\n--FD--\nsocket:[91]\n\n--PROGRESS--\n' + json.dumps(progress, separators=(',', ':')))

    def read(self, **kwargs):
        with patch.object(gate, 'guest_read', return_value=self.workload(**kwargs)):
            return gate.workload_read(Path('/unused'), dict(pid=22, start_ticks=123, sequence=6,
                                      pinned_ipv4='8.8.8.8'), '/run/agents-cloud-network-'+'a'*32, 7)

    def test_gate_requires_current_runtime_link_alias(self):
        operation = 'a' * 32
        claim = dict(host_ifindex=41, namespace='ac-persistent-' + operation,
                     namespace_device=10, namespace_inode=11, tap_ifindex=7, tap_mac='06:11:22:33:44:55')
        boundary = dict(operation_id=operation, claim=claim, vmm=dict(pid=42))
        for alias in ('shapebox:' + operation, 'agents-cloud:' + operation, 'shapebox:' + 'b' * 32):
            link = dict(ifindex=41, ifalias=alias, flags=[])
            tap = dict(ifindex=7, address=claim['tap_mac'])
            with self.subTest(alias=alias), \
                    patch.object(Path, 'lstat', side_effect=FileNotFoundError), \
                    patch.object(Path, 'read_text', side_effect=['TracerPid: 0\n', '42 (vmm) S']), \
                    patch.object(gate, 'process_identity', return_value=boundary['vmm']), \
                    patch.object(gate, 'running', return_value=dict(state='Running')), \
                    patch.object(gate.os, 'stat', return_value=Mock(st_dev=10, st_ino=11)), \
                    patch.object(gate, 'command', side_effect=[[link], [tap]]) as command:
                paths = (Path('/workspace'), Path('/pool'), Path('/jail'))
                if alias == 'shapebox:' + operation:
                    self.assertEqual(gate.kernel_sample(boundary, *paths)['veth_ifindex'], 41)
                    self.assertEqual(command.call_args_list[0].args[-1], 'acpo' + operation[:10])
                else:
                    with self.assertRaisesRegex(RuntimeError, 'Host egress gate'):
                        gate.kernel_sample(boundary, *paths)
                    self.assertEqual(command.call_count, 1)

    def test_guest_wire_uses_protocol_tags(self):
        body = json.dumps({'version':1, 'id':'gate-read-only', 'exec':{'exit_code':0, 'stdout':''}}).encode()
        class Socket:
            data = b'OK 1024\n' + struct.pack('>I', len(body)) + body
            sent = []
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def settimeout(self, value): pass
            def connect(self, value): pass
            def sendall(self, value): self.sent.append(value)
            def recv(self, size):
                value, self.data = self.data[:size], self.data[size:]
                return value
        sock = Socket()
        with patch.object(gate.socket, 'socket', return_value=sock):
            self.assertEqual(gate.guest_read('/unused', ['/bin/true']), '')
        request = json.loads(sock.sent[1][4:])
        self.assertEqual(set(request['exec']), {'argv','uid','gid','env','cwd','timeout_ms','max_output_bytes'})
        self.assertEqual(request['exec']['timeout_ms'], 1000)

    def test_owned_pending_socket(self):
        self.assertEqual(len(self.read()['pending_public_sockets']), 1)

    def test_idle_keepalive_not_pending(self):
        self.assertEqual(self.read(state='01', tx='00000000', timer='02')['pending_public_sockets'], [])

    def test_foreign_socket_not_evidence(self):
        self.assertEqual(self.read(inode='92')['pending_public_sockets'], [])

    def test_receipt_progress_rejected(self):
        with self.assertRaises(Exception):
            self.read(sequence=8)

    def test_closed_socket_rejected(self):
        with self.assertRaises(Exception):
            self.read(state='06')

    def test_initial_attach_stop_consumed_before_arming(self):
        stop = '*stopped,frame={func="futex"},thread-id="1",stopped-threads="all"'
        for delayed in (False, True):
            debugger = gate.HardwareBoundary.__new__(gate.HardwareBoundary)
            debugger.events = [] if delayed else [stop]
            debugger.line = Mock(side_effect=['=thread-selected,id="1"', stop])
            debugger.verify = Mock()
            debugger.attached_stop()
            self.assertEqual(debugger.events, [])
            debugger.verify.assert_called_once()
            debugger.breakpoint = '1'
            debugger.events = ['*stopped,reason="breakpoint-hit",bkptno="1"']
            debugger.reached()
            self.assertEqual(debugger.verify.call_count, 2)

    def test_initial_foreign_signal_refused(self):
        debugger = gate.HardwareBoundary.__new__(gate.HardwareBoundary)
        debugger.events = ['*stopped,reason="signal-received",signal-name="SIGSEGV",stopped-threads="all"']
        with self.assertRaises(Exception):
            debugger.attached_stop()

    def test_breakpoint_identity_rejected(self):
        debugger = gate.HardwareBoundary.__new__(gate.HardwareBoundary)
        debugger.events = ['*stopped,reason="breakpoint-hit",bkptno="2"']
        debugger.breakpoint = '1'
        with self.assertRaises(Exception):
            debugger.reached()

    def test_failed_detach_kills_debugger_then_resumes_exact_pidfd(self):
        debugger = gate.HardwareBoundary.__new__(gate.HardwareBoundary)
        debugger.identity = {'pid':22}
        debugger.pidfd, debugger.selector = 71, Mock()
        debugger.detached, debugger.running = False, False
        debugger.gdb = Mock()
        debugger.gdb.poll.return_value = None
        debugger.gdb.wait.side_effect = [gate.subprocess.TimeoutExpired('gdb', 3), 0]
        debugger.mi = Mock(side_effect=RuntimeError('detach refused'))
        status = 'TracerPid: 0\n'
        with patch.object(gate, 'process_identity', return_value={'pid':22}), \
             patch.object(gate.Path, 'read_text', side_effect=[status, '22 (helper) S 0']), \
             patch.object(gate.signal, 'pidfd_send_signal', create=True) as resume, \
             patch.object(gate.os, 'close') as close:
            debugger.close()
        debugger.gdb.kill.assert_called_once()
        resume.assert_called_once_with(71, signal.SIGCONT)
        close.assert_called_once_with(71)
        self.assertTrue(debugger.detached)

    def test_callback_failure_and_sigterm_always_detach(self):
        for kind in ('call', 'term', 'boundary', 'detach'):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                with patch.object(gate.os, 'geteuid', return_value=0):
                    observer = gate.ClosedGateObserver(work=directory, pool_root=directory, helper_pid=22,
                                helper_binary='/unused', helper_sha256='b'*64,
                                symbol_resolver='/unused', symbol_resolver_sha256='c'*64, progress={})
                class Debugger:
                    detached = False
                    identity = {'pid':22, 'start_ticks':123}
                    entry = 123
                    def __init__(self, **kw): pass
                    def reached(self, **kw):
                        raise RuntimeError('boundary failure')
                    def close(self):
                        self.detached = kind != 'detach'
                        if kind == 'detach': raise RuntimeError('detach failure')
                def call():
                    if kind == 'term': os.kill(os.getpid(), signal.SIGTERM)
                    if kind == 'call': raise RuntimeError('callback failure')
                    return {}
                oldterm = signal.getsignal(signal.SIGTERM)
                with patch.object(gate, 'HardwareBoundary', Debugger):
                    with self.assertRaises(Exception):
                        observer.resume(cycle=0, suspended={'suspend_receipt':{'manifest':{'source':{
                            'disk_owner_operation_id':'a'*32}}}}, before={'pid':22},
                            control='/run/agents-cloud-network-'+'a'*32, call=call)
                result = json.loads((Path(directory)/'checkpoint-gate-observer/released.json').read_text())
                self.assertFalse(result['completed'])
                self.assertEqual(result['helper_detached'], kind != 'detach')
                self.assertTrue(result['external_witness_required'])
                self.assertEqual(signal.getsignal(signal.SIGTERM), oldterm)
                self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0., 0.))


if __name__ == '__main__': unittest.main()
