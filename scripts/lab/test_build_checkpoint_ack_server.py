import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))   # python3 -I leaves the script directory off sys.path
from build_checkpoint_ack_server import overlay
ANCHORS=('"github.com/shapehost/shapebox/internal/auth"','flag.Parse()','\tserver := &http.Server{Addr: cfg.Listen, Handler: handler,')
class OverlayTests(unittest.TestCase):
    def test_exact_production_startup_preserved_except_three_insertions(self):
        raw=(Path(__file__).resolve().parents[2]/'cmd/control-plane/main.go').read_text()
        result=overlay(raw)
        self.assertIn('ackBarrier.Close()',result)
        self.assertIn('tls.VerifyClientCertIfGiven',result)
        # Startup database preparation (migrations, REL-05 A3 floor, SEC-07 role check).
        self.assertIn('floor, err := prepareDatabase(ctx, cfg, db, securityepoch.Current, os.Stderr)',result)
        self.assertIn('handler=ackBarrier',result)
        self.assertNotIn('checkpointackbarrier',raw)
        self.assertEqual(result.count('server := &http.Server{Addr: cfg.Listen, Handler: handler,'),1)
    def test_missing_or_duplicate_startup_anchor_rejected(self):
        raw=(Path(__file__).resolve().parents[2]/'cmd/control-plane/main.go').read_text()
        for anchor in ANCHORS:
            self.assertEqual(raw.count(anchor),1,anchor)
            for changed in (raw.replace(anchor,anchor[:-1]+'X'),raw+'\n'+anchor):
                with self.subTest(anchor=anchor),self.assertRaises(ValueError):overlay(changed)
if __name__=='__main__':unittest.main()
