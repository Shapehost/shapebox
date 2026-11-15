import ast
import subprocess
import unittest
from unittest.mock import Mock, patch

from checkpoint_network_qga_reader import QGALabReader, QGA_REMOTE
from checkpoint_network_witness_controller import SSHReader


class QGAReaderTests(unittest.TestCase):
    def test_clock_uses_guest_get_time_and_exact_vm(self):
        parent=Mock();parent.command.return_value=['strict-parent-ssh']
        reader=QGALabReader(parent,'agents-cloud-m0-01','7d884427-4524-4109-a73b-fc847229a72d')
        with patch('checkpoint_network_qga_reader.subprocess.check_output',return_value=b'1790000000.25\n'):
            self.assertEqual(reader.clock(),1790000000.25)
        self.assertEqual(parent.command.call_args.args[1],('agents-cloud-m0-01','7d884427-4524-4109-a73b-fc847229a72d','clock'))
        self.assertIn("'execute':'guest-get-time'",QGA_REMOTE)
        self.assertIn("['virsh','domuuid',vm]",QGA_REMOTE)
        self.assertIn("'qemu-agent-command',uuid",QGA_REMOTE)
        ast.parse(QGA_REMOTE)
        program=next(node.value.value for node in ast.parse(QGA_REMOTE).body if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='program' for t in node.targets))
        ast.parse(program)
        self.assertIn('os.O_NOFOLLOW',program)
        self.assertIn('s.st_ino',program)

    def test_replaced_vm_refused_before_any_qga_command(self):
        from types import SimpleNamespace
        with patch('sys.argv', ['reader','agents-cloud-m0-01','7d884427-4524-4109-a73b-fc847229a72d','clock']), patch('subprocess.run', return_value=SimpleNamespace(returncode=0,stdout=b'different-uuid\n')) as command:
            with self.assertRaises(AssertionError):exec(QGA_REMOTE,{})
            self.assertEqual(command.call_count,1)
            self.assertEqual(command.call_args.args[0],['virsh','domuuid','agents-cloud-m0-01'])

    def test_partial_master_start_attempts_owned_cleanup(self):
        reader=SSHReader('root@192.168.50.141');original=reader.prefix[:]
        with patch('checkpoint_network_witness_controller.subprocess.run',side_effect=[subprocess.TimeoutExpired('ssh',20),None]) as command:
            with self.assertRaises(subprocess.TimeoutExpired):
                with reader.warm():self.fail('must not enter')
            self.assertEqual(command.call_count,2)
            self.assertIn('exit',command.call_args.args[0])
            self.assertEqual(reader.prefix,original)

    def test_report_path_is_exact_and_no_exec_shell_is_used(self):
        parent=Mock();parent.command.return_value=['strict-parent-ssh'];reader=QGALabReader(parent,'agents-cloud-m0-01','7d884427-4524-4109-a73b-fc847229a72d')
        with patch('checkpoint_network_qga_reader.subprocess.check_output',return_value=b'{}'):
            self.assertEqual(reader.report_file('service-split-'+'a'*12,'result.json',1024),b'{}')
        for name in ('../credential','ticket','/etc/shadow'):
            with self.assertRaises(ValueError):reader.report_file('service-split-'+'a'*12,name,1024)
        with self.assertRaises(ValueError):QGALabReader(parent,'vm;id','7d884427-4524-4109-a73b-fc847229a72d')

    def test_owned_warmed_master_preserves_host_key_checks_and_closes(self):
        reader=SSHReader('root@192.168.50.141');original=reader.prefix[:]
        with patch('checkpoint_network_witness_controller.subprocess.run') as command:
            with reader.warm():
                self.assertIn('StrictHostKeyChecking=yes',reader.prefix)
                self.assertIn('-S',reader.prefix)
                socket=reader.prefix[reader.prefix.index('-S')+1]
                self.assertTrue(socket.startswith('/tmp/ac-clock-'))
                self.assertEqual(reader.prefix[-1],'root@192.168.50.141')
            self.assertEqual(command.call_count,3)
            self.assertIn('exit',command.call_args.args[0])
            self.assertEqual(reader.prefix,original)
        with self.assertRaises(ValueError):SSHReader('-oProxyCommand=bad')
