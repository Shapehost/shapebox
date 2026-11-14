import importlib.util
import pathlib
import unittest
import tempfile
import struct

spec = importlib.util.spec_from_file_location(
    'normalize_linux_ext4', pathlib.Path(__file__).with_name('normalize-linux-ext4.py'))
normalizer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(normalizer)


class CandidateImageBoundsTest(unittest.TestCase):
    def test_exact_parent_role_sizes(self):
        for parent, root_bytes in [('linux-images', 2 << 30), ('desktop-images', 4 << 30)]:
            for role, expected in [('root.ext4', root_bytes), ('data.ext4', 1 << 30)]:
                with self.subTest(parent=parent, role=role):
                    image = pathlib.Path('/var/lib/agents-cloud') / parent / 'candidate-Ab123' / role
                    self.assertEqual(normalizer.candidate_image_bytes(image), expected)

    def test_four_gib_geometry_keeps_existing_inode_budget(self):
        # Sparse synthetic metadata exercises the actual read-only geometry parser.
        with tempfile.TemporaryDirectory() as directory:
            image = pathlib.Path(directory) / 'root.ext4'
            with image.open('wb') as stream:
                stream.truncate(4 << 30)
            sb = bytearray(1024)
            for offset, value in {0: 131072, 4: 1048576, 24: 2, 32: 32768,
                                  40: 4096, 84: 11, 96: 0x80}.items():
                struct.pack_into('<I', sb, offset, value)
            for offset, value in {56: 0xEF53, 58: 1, 88: 256, 254: 64}.items():
                struct.pack_into('<H', sb, offset, value)
            with image.open('r+b') as stream:
                stream.seek(1024)
                stream.write(sb)
                stream.seek(4096)
                for group in range(32):
                    desc = bytearray(64)
                    struct.pack_into('<I', desc, 8, 2 + group * 32768)
                    stream.write(desc)
            geometry = normalizer.geometry(image)
            self.assertEqual(geometry['count'], 131072)
            self.assertEqual(len(geometry['tables']), 32)
            with image.open('r+b') as stream:
                stream.seek(1024)
                stream.write(struct.pack('<I', 262144))
            with self.assertRaisesRegex(RuntimeError, 'inode geometry exceeds bound'):
                normalizer.geometry(image)

    def test_other_parents_and_nested_paths_rejected(self):
        for path in [
            '/tmp/desktop-images/candidate-Ab123/root.ext4',
            '/var/lib/agents-cloud/other-images/candidate-Ab123/root.ext4',
            '/var/lib/agents-cloud/desktop-images/nested/candidate-Ab123/root.ext4',
            '/var/lib/agents-cloud/desktop-images/../candidate-Ab123/root.ext4',
            '/var/lib/agents-cloud/desktop-images/candidate-Ab123/extra/root.ext4',
        ]:
            with self.subTest(path=path), self.assertRaises(RuntimeError):
                normalizer.candidate_image_bytes(pathlib.Path(path))

    def test_published_names_and_unknown_roles_rejected(self):
        for name in ['published', 'candidate-', 'candidate-A_bad', 'candidate-Ab123/root.img']:
            path = pathlib.Path('/var/lib/agents-cloud/desktop-images') / name
            if name != 'candidate-Ab123/root.img':
                path /= 'root.ext4'
            with self.subTest(path=path), self.assertRaises(RuntimeError):
                normalizer.candidate_image_bytes(path)


if __name__ == '__main__':
    unittest.main()
