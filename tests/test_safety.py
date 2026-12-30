import os, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import fw_lua_script as fw

class SafetyTests(unittest.TestCase):
    def test_search_dirs_no_cwd(self):
        self.assertNotIn(Path(os.getcwd()), fw._search_dirs())
    def test_same_path_refused(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / 'a.lua'; f.write_text('x')
            with self.assertRaises(RuntimeError):
                fw.decrypt(str(f), str(f))
            with self.assertRaises(RuntimeError):
                fw.encrypt(str(f), str(f))
    def test_atomic_write_backs_up(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / 'out.lua'; out.write_text('old')
            fw._atomic_write_text(str(out), 'new')
            self.assertEqual(out.read_text(), 'new')
            self.assertEqual(len(list(Path(d).glob('out.lua.*.bak'))), 1)
    def test_batch_nested_output_refused(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(RuntimeError):
                fw.batch_decrypt(d, str(Path(d) / 'out'))
            with self.assertRaises(RuntimeError):
                fw.batch_encrypt(d, d)
    def test_detect_version(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / 'a.luac'; f.write_bytes(b'\x1bLua\x51rest')
            self.assertEqual(fw.detect_lua_version(str(f)), '5.1')
if __name__ == '__main__':
    unittest.main()
