import unittest
from pathlib import Path
from build_checkpoint_ack_server import overlay
class OverlayTests(unittest.TestCase):
    def test_exact_production_startup_preserved_except_three_insertions(self):
        raw=(Path(__file__).resolve().parents[2]/'cmd/control-plane/main.go').read_text()
        result=overlay(raw)
        self.assertIn('ackBarrier.Close()',result)
        self.assertIn('tls.VerifyClientCertIfGiven',result)
        self.assertIn('migrations.Apply(ctx, db)',result)
        self.assertIn('handler=ackBarrier',result)
        self.assertNotIn('checkpointackbarrier',raw)
        self.assertEqual(result.count('server := &http.Server{Addr: cfg.Listen, Handler: handler,'),1)
    def test_missing_or_duplicate_startup_anchor_rejected(self):
        raw=(Path(__file__).resolve().parents[2]/'cmd/control-plane/main.go').read_text()
        for changed in (raw.replace('flag.Parse()','flag.ParseCustom()'),raw+'\nflag.Parse()'):
            with self.assertRaises(ValueError):overlay(changed)
if __name__=='__main__':unittest.main()
