import unittest
import hashlib
import json
from file_stream_fault_fixture import terminal

class TerminalTests(unittest.TestCase):
    def test_partial_release_has_no_verified_descriptor(self):
        value={'id':'owned','phase':'released','command':{'transfer_id':'owned'},'receipt':{'state':'released','transfer_id':'owned','descriptor_sha256':''}}
        self.assertEqual(terminal(value,'owned','released'),value['receipt'])
        value['receipt']['descriptor_sha256']='invented'
        with self.assertRaises(RuntimeError):terminal(value,'owned','released')
    def test_nonterminal_and_foreign_never_count_as_completion(self):
        value={'id':'owned','phase':'releasing','command':{'transfer_id':'owned'},'receipt':{'state':'released','transfer_id':'owned'}}
        with self.assertRaises(RuntimeError):terminal(value,'owned','released')
        value['phase']='released'
        with self.assertRaises(RuntimeError):terminal(value,'foreign','released')
    def test_receipt_requires_canonical_descriptor_digest(self):
        descriptor={'version':2,'transfer_id':'owned','command_sha256':'a'*64,'size':0,'content_sha256':hashlib.sha256(b'').hexdigest()}
        digest=hashlib.sha256(json.dumps(descriptor,separators=(',',':')).encode()).hexdigest()
        value={'id':'owned','phase':'committed','command':{'transfer_id':'owned'},'descriptor':descriptor,'receipt':{'state':'committed','transfer_id':'owned','command_sha256':'a'*64,'descriptor_sha256':digest}}
        terminal(value,'owned','committed')
        value['receipt']['descriptor_sha256']='b'*64
        with self.assertRaises(RuntimeError):terminal(value,'owned','committed')
    def test_descriptor_command_binding_required(self):
        value={'id':'owned','phase':'committed','command':{'transfer_id':'owned'},'descriptor':{'transfer_id':'owned','command_sha256':'one'},'receipt':{'state':'committed','transfer_id':'owned','command_sha256':'two'}}
        with self.assertRaises(RuntimeError):terminal(value,'owned','committed')

if __name__=='__main__':unittest.main()
