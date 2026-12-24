"""Resolve exactly the source/build pair prepared by tools/air/mk-replay.sh."""
import hashlib
import os
from pathlib import Path
import re
import subprocess

USERLAND = Path(__file__).resolve().parents[3]


def stamp(root):
    script = root / "tools/air/mk-replay.sh"
    mesa = root / "tools/mesa"
    patches = sorted((mesa / "rebase-26").glob("*-nir-*.patch"))
    version = re.search(r"^VERSION=([0-9.]+)$", script.read_text(encoding="utf-8"), re.M)
    if not version or not patches:
        raise ValueError("incomplete host Mesa replay inputs")
    # Mesa symlinks this checkout. Stamping just the patches used to let
    # a modified AIR header or draw include reuse an unrelated host archive.
    air = mesa / "air"
    units = sorted(p for p in air.iterdir() if p.suffix in (".c", ".inc", ".h", ".build"))
    if not units or not (air / "air_metal.c").is_file():
        raise ValueError("missing host AIR source")
    digest = hashlib.sha256()
    for source in [script, mesa / "air-frontend.patch", *patches,
                   mesa / "rebase-26/0036-window-space-position.patch",
                   root / "tools/air/air_vertex.c", *units]:
        digest.update(source.relative_to(root).as_posix().encode("utf-8") + b"\0")
        digest.update(hashlib.sha256(source.read_bytes()).digest())
    return version[1], digest.hexdigest()[:16]


def replay_dirs(root=USERLAND):
    """Do not glob archive names, mix two stamps, or use a different checkout."""
    directory = Path(os.environ.get("AIR_HOST_DIR") or root / "build/mesa-host-replay").resolve()
    version, key = stamp(root)
    src = directory / f"mesa-{version}-{key}"
    build = directory / f"build-{key}"
    vertex = root / "tools/air/air_vertex.c"
    if not ((src / "meson.build").is_file() and (build / "build.ninja").is_file()
            and (src / "src/compiler/air").resolve() == (root / "tools/mesa/air").resolve()
            and (root / "tools/mesa/air").is_dir()
            and (src / "src/gallium/air_vertex.c").resolve() == vertex.resolve()
            and (build / "src/compiler/air/libair.a").is_file()):
        raise FileNotFoundError(f"missing matching Mesa replay pair {version}-{key}; "
                                "run tools/air/mk-replay.sh in this checkout")
    return src, build


def brew_file(formula, name):
    """Resolve a dependency from this runner's Homebrew, on Intel or Apple silicon."""
    prefix = subprocess.check_output(["brew", "--prefix", formula], text=True).strip()
    root = Path(prefix)
    result = root / name
    if not root.is_absolute() or not result.is_file():
        raise FileNotFoundError(f"missing Homebrew {formula} file {result}")
    return str(result)


if __name__ == "__main__":
    print(stamp(USERLAND)[1])
