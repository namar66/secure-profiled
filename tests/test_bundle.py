import importlib.util
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("secure_profiled_bundle", ROOT / "scripts" / "bundle.py")
bundle = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bundle)


class BundleTest(unittest.TestCase):
    def test_pack_excludes_binary_and_old_bundles_and_roundtrips_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "secure-profiled"
            src.mkdir()
            source = 'fn main() {\n    println!("```");\n}\n'
            (src / "main.rs").write_text(source)
            markdown = "# Title\n\n```sh\necho ok\n```\n\nlast line without newline"
            (src / "README.md").write_text(markdown)
            (src / "logo.jpeg").write_bytes(b"\xff\xd8\xff\x00binary")
            (src / "old-bundle.md").write_text("old generated output\n")
            output = root / "new-bundle.md"

            bundle.cmd_pack(src, output)
            packed = output.read_text()
            self.assertFalse(packed.endswith("\n\n"))
            self.assertIn("secure-profiled/main.rs", packed)
            self.assertNotIn("logo.jpeg", packed)
            self.assertNotIn("old-bundle.md", packed)

            unpacked = root / "unpacked"
            bundle.cmd_unpack(output, unpacked)
            self.assertEqual(
                (unpacked / "secure-profiled" / "main.rs").read_text(),
                source,
            )
            self.assertEqual(
                (unpacked / "secure-profiled" / "README.md").read_text(),
                markdown,
            )
            self.assertFalse((unpacked / "secure-profiled" / "logo.jpeg").exists())
            self.assertFalse((unpacked / "secure-profiled" / "old-bundle.md").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
