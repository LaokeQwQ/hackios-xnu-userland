#!/usr/bin/env python3
"""Build the same signed control app from a standalone or k90auto object directory."""
import math
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import zipfile
import zlib

def _png_chunk(kind: bytes, body: bytes) -> bytes:
    return (
        struct.pack(">I", len(body))
        + kind
        + body
        + struct.pack(">I", zlib.crc32(kind + body) & 0xFFFFFFFF)
    )


def render_app_icon_png(size: int) -> bytes:
    """Generate a crisp native iOS-style app icon (deep slate gradient + three cyan/white sliders)."""
    rows = bytearray()
    s = float(size)
    row_ys = (0.31 * s, 0.50 * s, 0.69 * s)
    knob_xs = (0.36 * s, 0.66 * s, 0.44 * s)
    track_x0 = 0.21 * s
    track_x1 = 0.79 * s
    track_half = max(1.5, 0.032 * s)
    knob_r = max(4.0, 0.088 * s)

    for y in range(size):
        rows.append(0)
        fy = y + 0.5
        t = fy / s
        bg_r = 16.0 + 12.0 * (1.0 - t)
        bg_g = 26.0 + 22.0 * (1.0 - t)
        bg_b = 46.0 + 38.0 * (1.0 - t)
        for x in range(size):
            fx = x + 0.5
            r, g, b = bg_r, bg_g, bg_b

            # Soft upper cyan atmospheric glow
            gd = math.hypot((fx - 0.5 * s) / (0.65 * s), (fy - 0.18 * s) / (0.55 * s))
            if gd < 1.0:
                glow = (1.0 - gd) * (1.0 - gd) * 0.28
                r += (56.0 - r) * glow
                g += (189.0 - g) * glow
                b += (248.0 - b) * glow

            # Three control sliders (rounded track + active cyan fill + white thumb)
            for ty, kx in zip(row_ys, knob_xs):
                cx = max(track_x0, min(track_x1, fx))
                td = math.hypot(fx - cx, fy - ty)
                if td <= track_half + 0.8:
                    alpha = max(0.0, min(1.0, track_half + 0.5 - td))
                    if fx <= kx:
                        tr, tg, tb = 56.0, 214.0, 245.0
                    else:
                        tr, tg, tb = 88.0, 108.0, 138.0
                    r = r + (tr - r) * alpha
                    g = g + (tg - g) * alpha
                    b = b + (tb - b) * alpha

                kd = math.hypot(fx - kx, fy - ty)
                if kd <= knob_r + 1.0:
                    alpha = max(0.0, min(1.0, knob_r + 0.5 - kd))
                    shade = 0.94 + 0.06 * max(0.0, 1.0 - kd / knob_r)
                    kr, kg, kb = 250.0 * shade, 253.0 * shade, 255.0
                    r = r + (kr - r) * alpha
                    g = g + (kg - g) * alpha
                    b = b + (kb - b) * alpha

            rows.append(max(0, min(255, int(round(r)))))
            rows.append(max(0, min(255, int(round(g)))))
            rows.append(max(0, min(255, int(round(b)))))

    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0))
        + _png_chunk(b"sRGB", b"\x00")
        + _png_chunk(b"IDAT", zlib.compress(bytes(rows), 9))
        + _png_chunk(b"IEND", b"")
    )


def write_app_icons(app_dir: Path) -> None:
    for size, scale in ((120, 2), (180, 3)):
        (app_dir / f"AppIcon60x60@{scale}x.png").write_bytes(render_app_icon_png(size))


def assemble_app_and_ipa(
    binary: Path,
    info_plist: Path,
    entitlements: Path,
    out_dir: Path,
    codesign: bool = True,
) -> tuple[Path, Path]:
    """Assemble signed AnnibaleControl.app bundle and TrollStore-installable AnnibaleControl.ipa."""
    app_dir = out_dir / "AnnibaleControl.app"
    ipa_path = out_dir / "AnnibaleControl.ipa"
    if app_dir.exists():
        shutil.rmtree(app_dir)
    app_dir.mkdir(parents=True, exist_ok=True)

    exe_dst = app_dir / "AnnibaleControl"
    shutil.copy2(binary, exe_dst)
    exe_dst.chmod(0o755)
    shutil.copy2(info_plist, app_dir / "Info.plist")
    l10n_dir = info_plist.parent / "control_l10n"
    if l10n_dir.is_dir():
        for lproj in sorted(l10n_dir.glob("*.lproj")):
            if lproj.is_dir():
                dst_lproj = app_dir / lproj.name
                dst_lproj.mkdir(parents=True, exist_ok=True)
                for item in sorted(lproj.iterdir()):
                    if item.is_file():
                        shutil.copy2(item, dst_lproj / item.name)
    for name in ("packages.json", "irisin.json", "NOTICE.txt"):
        shutil.copy2(info_plist.parent.parent / "bootstrap" / name, app_dir / name)
    (app_dir / "PkgInfo").write_bytes(b"APPL????")
    write_app_icons(app_dir)

    if codesign and sys.platform == "darwin":
        subprocess.run(
            ["/usr/bin/codesign", "--force", "--sign", "-", "--entitlements", str(entitlements), str(app_dir)],
            check=True,
        )

        subprocess.run(["/usr/bin/codesign", "--verify", "--strict", str(app_dir)], check=True)

    if ipa_path.exists():
        ipa_path.unlink()
    with zipfile.ZipFile(ipa_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for item in sorted(app_dir.rglob("*")):
            if item.is_file():
                arc = Path("Payload") / app_dir.name / item.relative_to(app_dir)
                # The installer uses the IPA digest to respect a manual uninstall of this build.
                entry = zipfile.ZipInfo.from_file(item, str(arc))
                entry.date_time = (1980, 1, 1, 0, 0, 0)
                zf.writestr(entry, item.read_bytes(), compress_type=zipfile.ZIP_DEFLATED)
    return app_dir, ipa_path


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: control_ipa.py OBJECT_DIR OUTPUT_DIR")
    obj, out = map(Path, sys.argv[1:])
    apps = Path(__file__).resolve().parent / "src/apps"
    assemble_app_and_ipa(obj / "annibale_control", apps / "control_app.plist",
                         apps / "control_app.entitlements", out)


if __name__ == "__main__":
    main()
