#!/usr/bin/env python3
"""Validate the on-device importer. Use ANNIBALE_BOOTSTRAP_INPUTS for Sileo and ANNIBALE_IRISIN_INPUTS for Irisin."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


SOURCE = Path(__file__).resolve().parents[2] / 'userland/src/bootstrap'


def main():
    if shutil.which('go') is None:
        print('SKIP: needs Go 1.25 or newer')
        return 77
    env = dict(os.environ)
    env.setdefault('GOTOOLCHAIN', 'go1.25.5')
    for name in ('ANNIBALE_BOOTSTRAP_INPUTS', 'ANNIBALE_IRISIN_INPUTS'):
        if env.get(name):
            env[name] = str(Path(env[name]).resolve(strict=True))
    subprocess.run(['go', 'test', '-mod=readonly', '-count=1', '-v', './...'], cwd=SOURCE, env=env, check=True)
    if sys.platform == 'darwin':
        with tempfile.TemporaryDirectory(prefix='control-import-') as tmp:
            binary = Path(tmp) / 'annibale-bootstrap'
            subprocess.run(['sh', 'build.sh', str(binary)], cwd=SOURCE, env=env, check=True)
            image = binary.read_bytes()
            assert str(Path.home()).encode() not in image
            assert b'bootstrap-iphoneos-arm64.tar.zst' in image
            subprocess.run(['xcrun', 'lipo', '-verify_arch', 'arm64', str(binary)], check=True)
            load = subprocess.check_output(['xcrun', 'vtool', '-show-build', str(binary)], text=True)
            assert 'platform IOS' in load, load
    return 0


if __name__ == '__main__':
    sys.exit(main())
