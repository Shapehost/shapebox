import os
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch
import lab_identity as identity
from checkpoint_network_two_cycle_launcher import guest_command

class IdentityTests(unittest.TestCase):
    def test_exact_pairs_and_no_host_only_bypass(self):
        for host,uuid in identity.LABS.items():
            self.assertEqual(identity.validate_identity(host,uuid.upper()+'\n',0),host)
            for badhost,baduuid,uid in [('unknown',uuid,0),(host+'.domain',uuid,0),(host,'',0),(host,uuid,1000),(host,next(v for k,v in identity.LABS.items() if k!=host),0)]:
                with self.subTest(host=badhost,uuid=baduuid,uid=uid),self.assertRaises(RuntimeError):identity.validate_identity(badhost,baduuid,uid)

    def test_live_reader_requires_actual_dmi_no_environment_override(self):
        with patch.dict(os.environ,{'AGENTS_CLOUD_LAB_UUID':identity.LABS['agents-cloud-m0-02']}),patch.object(identity.socket,'gethostname',return_value='agents-cloud-m0-02'),patch.object(identity.os,'geteuid',return_value=0),patch.object(identity.Path,'read_text',return_value=identity.LABS['agents-cloud-m0-01']),self.assertRaises(RuntimeError):identity.require_lab()
        with patch.object(identity.Path,'read_text',side_effect=OSError('missing')),self.assertRaises(OSError):identity.require_lab()

    def test_launcher_binds_selected_pair_before_reading_configuration(self):
        args=('/opt/bundle','/var/candidate','/opt/config','/opt/initrd','a'*64,'b'*40)
        for host,uuid in identity.LABS.items():
            script=guest_command(*args,lab_vm=host,lab_uuid=uuid)['arguments']['arg'][1]
            self.assertLess(script.index('/sys/class/dmi/id/product_uuid'),script.index('. /opt/agents-cloud-lab/secrets'))
            self.assertIn('test "$(hostname)" = '+host,script);self.assertIn(uuid,script)
        with self.assertRaises(RuntimeError):guest_command(*args,lab_vm='agents-cloud-m0-02',lab_uuid=identity.LABS['agents-cloud-m0-01'])

    def test_builder_worker_guard_is_self_contained_and_rejects_swaps(self):
        for name in ('build-linux-rootfs.sh','build-desktop-rootfs.sh','build-android-rootfs.sh','build-android-kernel.sh','acquire-redroid.sh'):
            source=Path(__file__).with_name(name).read_text()
            block=source[source.index('case "$lab_identity" in'):source.index('\nesac',source.index('case "$lab_identity" in'))+6]
            for host,uuid in identity.LABS.items():
                for supplied,code in ((host+':'+uuid,0),(host+':wrong',19),('unknown:'+uuid,19)):
                    p=subprocess.run(['bash','-c','fail() { exit 19; }; lab_identity="$1"; '+block,'fixture',supplied],capture_output=True)
                    self.assertEqual(p.returncode,code if name in ('build-linux-rootfs.sh','build-desktop-rootfs.sh') else (0 if code==0 else 1))

if __name__=='__main__':unittest.main()
