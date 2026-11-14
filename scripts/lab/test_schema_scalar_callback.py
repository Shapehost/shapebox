import ast
from pathlib import Path
from types import SimpleNamespace
import unittest

class SQLCallbackTests(unittest.TestCase):
    def callback(self, output):
        tree=ast.parse(Path(__file__).with_name('service_split_smoke.py').read_text())
        fn=next(n for n in ast.walk(tree) if isinstance(n,ast.FunctionDef) and n.name=='sql')
        calls=[]
        def run(args,**kw):
            calls.append((args,kw))
            return SimpleNamespace(returncode=0,stdout=output)
        def require(ok,message):
            if not ok:raise RuntimeError(message)
        ns={'subprocess':SimpleNamespace(run=run),'pg':{},'require':require}
        exec(compile(ast.Module(body=[fn],type_ignores=[]),'<sql-callback>','exec'),ns)
        return ns['sql'],calls
    def test_quiet_scalar_return(self):
        fn,calls=self.callback(b'42\n')
        self.assertEqual(fn('SET search_path TO owned; SELECT 42'),'42\n')
        for flag in ('-X','-A','-t','-q'):self.assertIn(flag,calls[0][0])
        self.assertTrue(calls[0][1]['capture_output'])
    def test_oversized_result_rejected(self):
        fn,_=self.callback(b'x'*65537)
        with self.assertRaisesRegex(RuntimeError,'exceeds bound'):fn('SELECT value')

if __name__=='__main__':unittest.main()
