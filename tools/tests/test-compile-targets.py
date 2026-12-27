#!/usr/bin/env python3
"""Exercise real clang -MMD files and the incremental compiler in an isolated tree."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "userland"))
import compile_targets as build


class IncrementalBuild(unittest.TestCase):
    def test_include_change(self):
        for folder, multiple in (("plain", False), ("two words", True)):
            with self.subTest(folder=folder), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp).resolve() / folder
                obj = root / "obj"
                (obj / ".deps").mkdir(parents=True)
                inc = root / "video.inc"
                inc.write_text("#define LEVEL 17\n")
                src = root / "main.c"
                src.write_text('#include "video.inc"\nint main(void) { return LEVEL; }\n')
                sources = [src.name]
                if multiple:
                    (root / "other.c").write_text("int other(void) { return 0; }\n")
                    sources.append("other.c")
                target = {"name": "sample", "type": "exe", "sources": sources, "flags": ["-O1"]}
                cache = {}

                def compile_once():
                    name, compiled, entry = build.build_target(target, obj, root, cache)
                    cache[name] = entry
                    return compiled, entry

                with patch.object(build, "USERLAND_DIR", root):
                    with patch.object(subprocess, "run", wraps=subprocess.run) as run:
                        compiled, initial = compile_once()
                    self.assertTrue(compiled)
                    self.assertIn(str(inc), initial["deps"])
                    self.assertFalse(compile_once()[0])
                    inc.write_text("#define LEVEL 42\n")
                    compiled, rebuilt = compile_once()
                    self.assertTrue(compiled)
                    self.assertNotEqual(initial["output_sha256"], rebuilt["output_sha256"])
                    self.assertFalse(compile_once()[0])

                    # A source-only legacy entry still has a valid binary hash.
                    commands = [call.args[0] for call in run.call_args_list
                                if call.args[0][:len(build.CLANG_CMD)] == build.CLANG_CMD]
                    self.assertEqual(len(commands), 3 if multiple else 1)
                    old_cmd = "; ".join(" ".join(args) for args in commands)
                    cache["sample"] = dict(rebuilt, cmd_hash=hashlib.sha256(old_cmd.encode()).hexdigest(),
                                           deps={str(src): build.sha256_file(src)})
                    compiled, refreshed = compile_once()
                    self.assertTrue(compiled)
                    self.assertIn(str(inc), refreshed["deps"])
                    self.assertFalse(compile_once()[0])


if __name__ == "__main__":
    unittest.main(verbosity=2)
