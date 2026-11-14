import ast
from pathlib import Path
import unittest
from linux_product_fixture import preview_callback_method

class PreviewHooksTests(unittest.TestCase):
    def test_optional_hooks_and_failure_propagation(self):
        preview_callback_method(lambda x: None,'cleanup')
        class Callback:
            def before_stop(self):raise RuntimeError('owned stream failed')
        with self.assertRaisesRegex(RuntimeError,'owned stream'):
            preview_callback_method(Callback(),'before_stop')

    def test_lifecycle_hooks_in_finally_guarded_scope(self):
        source=Path(__file__).with_name('linux_product_fixture.py').read_text()
        tree=ast.parse(source)
        run=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='run')
        guarded=next(n for n in run.body if isinstance(n,ast.Try) and 'preview_callback_method' in ast.unparse(n.finalbody))
        body=ast.unparse(guarded.body)
        self.assertLess(body.index("'before_stop'"),body.index("'Candidate stop rejected'"))
        self.assertLess(body.index("'Candidate did not stop'"),body.index("'after_stop'"))
        self.assertIn("'cleanup'",ast.unparse(guarded.finalbody))
        self.assertIn('return progress',body)

if __name__=='__main__':unittest.main()
