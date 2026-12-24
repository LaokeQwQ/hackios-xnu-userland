#!/usr/bin/env python3
"""Test stamp matching without a GPU, framework SDK, or Mesa build."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from air_replay_inputs import brew_file, replay_dirs, stamp


class ReplayInputs(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.directory = self.root / "alternate"
        env = patch.dict(os.environ, AIR_HOST_DIR=str(self.directory))
        env.start()
        self.addCleanup(env.stop)
        self.patch = self.root / "tools/mesa/rebase-26/0016-nir-test.patch"
        for f in [self.root / "tools/air/mk-replay.sh", self.patch, self.root / "tools/mesa/air-frontend.patch",
                  self.patch.with_name("0036-window-space-position.patch")]:
            f.parent.mkdir(exist_ok=True, parents=True)
            f.write_bytes(b"VERSION=26.2.5\n")
        self.air = self.root / "tools/mesa/air"
        self.air.mkdir()
        self.vertex = self.root / "tools/air/air_vertex.c"
        self.vertex.write_bytes(b"vertex")
        (self.air / "air_metal.c").write_bytes(b"units")
        self.draw = self.air / "air_metal_render_draw.inc"
        self.draw.write_bytes(b"draw")
        version, key = stamp(self.root)
        self.src = self.directory / f"mesa-{version}-{key}"
        self.build = self.directory / f"build-{key}"
        (self.src / "src/compiler").mkdir(parents=True)
        (self.src / "src/gallium").mkdir(parents=True)
        (self.build / "src/compiler/air").mkdir(parents=True)
        (self.src / "meson.build").touch()
        (self.build / "build.ninja").touch()
        self.lib = self.build / "src/compiler/air/libair.a"
        self.lib.touch()

    def test_cellar_is_runner_specific(self):
        for name in ("Intel Mac", "ARM"):
            prefix = self.root / name / "opt/zstd"
            lib = prefix / "lib/libzstd.dylib"
            lib.parent.mkdir(parents=True)
            lib.touch()
            with patch("air_replay_inputs.subprocess.check_output", return_value=str(prefix) + "\n") as cmd:
                self.assertEqual(brew_file("zstd", "lib/libzstd.dylib"), str(lib))
                cmd.assert_called_once_with(["brew", "--prefix", "zstd"], text=True)
                with self.assertRaises(FileNotFoundError):
                    brew_file("zstd", "lib/not-installed")

    def test_empty_prefix_never_uses_a_relative_file(self):
        with patch("air_replay_inputs.subprocess.check_output", return_value=""):
            with self.assertRaises(FileNotFoundError):
                brew_file("llvm", Path(__file__).name)

    def test_no_cross_stamp_or_archive_fallback(self):
        (self.directory / "mesa-26.2.5.tar.xz").touch()
        (self.directory / "build-ffffffffffffffff").mkdir()
        self.assertRaises(FileNotFoundError, replay_dirs, self.root)

    def test_empty_source_is_not_a_checkout(self):
        (self.src / "src/compiler/air").mkdir()
        self.assertRaises(FileNotFoundError, replay_dirs, self.root)

    def test_stamp_ignores_non_nir_patches(self):
        before = stamp(self.root)
        self.patch.with_name("0015-display-unrelated.patch").write_bytes(b"ignored")
        self.assertEqual(stamp(self.root), before)
        self.patch.write_bytes(b"changed")
        self.assertNotEqual(stamp(self.root), before)

    def test_key_covers_linked_inputs_and_paths(self):
        before = stamp(self.root)
        for path in (self.draw, self.vertex, self.air / "air_metal.c"):
            with self.subTest(path=path):
                data = path.read_bytes()
                path.write_bytes(data + b"v2")
                self.assertNotEqual(stamp(self.root), before)
                path.write_bytes(data)
                self.assertEqual(stamp(self.root), before)
        self.draw.rename(self.air / "other.inc")
        self.assertNotEqual(stamp(self.root), before)

    def test_incomplete_source_inventory_fails(self):
        (self.air / "air_metal.c").unlink()
        self.assertRaises(ValueError, stamp, self.root)

    def test_symlinked_source_tree(self):
        try:
            (self.src / "src/compiler/air").symlink_to(self.air, target_is_directory=True)
        except OSError:
            if os.name == "nt":
                self.skipTest("no directory symlink permission")
            raise
        self.assertRaises(FileNotFoundError, replay_dirs, self.root)
        linked = self.src / "src/gallium/air_vertex.c"
        linked.write_bytes(self.vertex.read_bytes())
        self.assertRaises(FileNotFoundError, replay_dirs, self.root)
        linked.unlink()
        linked.symlink_to(self.vertex)
        self.assertEqual(replay_dirs(self.root), (self.src.resolve(), self.build.resolve()))
        self.draw.write_bytes(b"new source")
        self.assertRaises(FileNotFoundError, replay_dirs, self.root)
        self.draw.write_bytes(b"draw")
        self.lib.unlink()
        self.assertRaises(FileNotFoundError, replay_dirs, self.root)
        self.lib.touch()
        self.patch.with_name("0017-nir-extra.patch").write_bytes(b"next")
        self.assertRaises(FileNotFoundError, replay_dirs, self.root)


if __name__ == "__main__":
    unittest.main()
