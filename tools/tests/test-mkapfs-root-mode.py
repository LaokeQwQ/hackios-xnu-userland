#!/usr/bin/env python3
"""Verify APFS volume root inode 2 stays 0o755 even when staged under host umask 077."""
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
APFS_TOOLS = ROOT / "tools/apfs"
sys.path.insert(0, str(APFS_TOOLS))
import apfs  # noqa: E402


FAKE_ADB = """#!/usr/bin/env python3
import os, shlex, shutil, subprocess, sys
phone = os.environ["FAKE_PHONE"]
args = sys.argv[3:]
here = lambda p: p.replace("/data/local/tmp/", phone + "/tmp/")
if args[0] in ("pull", "push"):
    shutil.copyfile(here(args[1]), here(args[2]))
    sys.exit(0)
cmd = shlex.split(args[1])[2]
for a, b in (
    ("readlink -f /dev/block/by-name/darwin_var", "echo " + phone + "/by-name/darwin_var"),
    ("/dev/block/by-name/", phone + "/by-name/"),
    ("blockdev --getsize64", "stat -f %z" if sys.platform == "darwin" else "stat -c %s"),
    ("sha256sum", "shasum -a 256" if sys.platform == "darwin" else "sha256sum"),
    ("conv=notrunc,fsync", "conv=notrunc"),
    ("id -u", "echo 0"),
):
    cmd = cmd.replace(a, b)
sys.exit(subprocess.run(["bash", "-c", here(cmd)]).returncode)
"""


def root_inode_mode(image: Path) -> int:
    c = apfs.Container(str(image))
    try:
        vol = c.volumes()[0]
        return stat.S_IMODE(vol.inode(apfs.ROOT_DIR_INO_NUM).mode)
    finally:
        c.close()


class MkapfsRootModeTest(unittest.TestCase):
    def test_mkapfs_promotes_0700_volume_root_to_0755_and_preserves_child_modes(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            tree = work / "tree"
            old = os.umask(0o077)
            try:
                tree.mkdir()
                (tree / "private_dir").mkdir()
                self.assertEqual(stat.S_IMODE(tree.stat().st_mode), 0o700)
            finally:
                os.umask(old)
            img = work / "out.apfs"
            subprocess.run(
                [sys.executable, str(APFS_TOOLS / "mkapfs.py"), "-o", str(img), f"Test={tree}"],
                check=True,
                stdout=subprocess.DEVNULL,
            )
            self.assertEqual(root_inode_mode(img), 0o755)
            c = apfs.Container(str(img))
            try:
                vol = c.volumes()[0]
                child_id, _ = vol.lookup("/private_dir")
                self.assertEqual(stat.S_IMODE(vol.inode(child_id).mode), 0o700)
            finally:
                c.close()

    def test_annfs_to_apfs_format_under_umask_077_writes_0755_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            bin_dir = work / "bin"
            bin_dir.mkdir()
            adb = bin_dir / "adb"
            adb.write_text(FAKE_ADB)
            adb.chmod(0o755)

            phone = work / "phone"
            (phone / "by-name").mkdir(parents=True)
            (phone / "tmp").mkdir()
            part = phone / "by-name/darwin_var"
            with open(part, "wb") as f:
                f.truncate(1024 * 1024 * 1024)
            (phone / "by-name/darwin_nvram").write_bytes(b"")

            env = dict(os.environ, FAKE_PHONE=str(phone), PATH=f"{bin_dir}:{os.environ['PATH']}")
            subprocess.run(
                [sys.executable, str(APFS_TOOLS / "annfs-to-apfs.py"), "--serial", "fake",
                 "--backup-dir", str(work / "backup"), "--format"],
                env=env,
                preexec_fn=lambda: os.umask(0o077),
                check=True,
                stdout=subprocess.DEVNULL,
            )
            self.assertEqual(root_inode_mode(part), 0o755)


if __name__ == "__main__":
    unittest.main()
