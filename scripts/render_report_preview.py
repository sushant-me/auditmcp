#!/usr/bin/env python3
"""Regenerate docs/assets/report-preview.png from the quickstart demo.

The script scans examples/quickstart with the current package, renders the
generated report.html with headless Chromium, and embeds the auditmcp version
in the PNG metadata so a docs consistency check can detect a stale preview.
"""

from __future__ import annotations

import argparse
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from auditmcp import __version__  # noqa: E402


def _png_text_chunk(key: str, value: str) -> bytes:
    data = key.encode("latin1") + b"\x00" + value.encode("latin1")
    chunk_type = b"tEXt"
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def embed_png_text(path: Path, key: str, value: str) -> None:
    """Insert (or replace) a tEXt chunk before IEND."""

    raw = path.read_bytes()
    if raw[:8] != b"\x89PNG\r\n\x1a\n":
        raise SystemExit(f"not a PNG: {path}")
    marker = _png_text_chunk(key, value)
    output = bytearray(raw[:8])
    pos = 8
    replaced = False
    while pos + 12 <= len(raw):
        length = struct.unpack(">I", raw[pos : pos + 4])[0]
        chunk_type = raw[pos + 4 : pos + 8]
        chunk = raw[pos : pos + 12 + length]
        pos += 12 + length
        if chunk_type == b"tEXt":
            data = raw[pos - 12 - length + 8 : pos - 4]
            existing_key = data.split(b"\x00", 1)[0]
            if existing_key == key.encode("latin1"):
                output.extend(marker)
                replaced = True
                continue
        if chunk_type == b"IEND" and not replaced:
            output.extend(marker)
            replaced = True
        output.extend(chunk)
    if not replaced:
        raise SystemExit("PNG has no IEND chunk")
    path.write_bytes(bytes(output))


def _browser(explicit: str | None) -> str:
    candidates = [explicit] if explicit else []
    candidates += [os.environ.get("CHROMIUM"), "chromium", "chromium-browser", "google-chrome"]
    for candidate in candidates:
        if candidate and shutil.which(candidate):
            return candidate
    raise SystemExit(
        "Chromium is required to render the preview; install it or set CHROMIUM to the binary path"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default=str(ROOT / "docs" / "assets" / "report-preview.png"))
    parser.add_argument("--chromium", help="Chromium or Chrome binary name or path")
    parser.add_argument("--window-size", default="1280,1500")
    args = parser.parse_args()
    target = Path(args.output).resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="auditmcp-preview-") as temp_dir:
        temp = Path(temp_dir)
        out = temp / "out"
        command = [
            sys.executable,
            "-m",
            "auditmcp",
            "scan",
            str(ROOT / "examples" / "quickstart"),
            "--out",
            str(out),
            "--offline",
            "--sandbox",
            "off",
            "--quiet",
        ]
        result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, check=False)
        if result.returncode not in (0, 1):
            print(result.stdout)
            print(result.stderr)
            raise SystemExit(f"auditmcp scan failed with exit code {result.returncode}")
        report = out / "report.html"
        if not report.is_file():
            raise SystemExit("scan did not produce report.html")
        screenshot = temp / "preview.png"
        browser = _browser(args.chromium)
        browser_result = subprocess.run(
            [
                browser,
                "--headless",
                "--no-sandbox",
                "--disable-gpu",
                "--hide-scrollbars",
                f"--window-size={args.window_size}",
                f"--screenshot={screenshot}",
                report.as_uri(),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if browser_result.returncode != 0 or not screenshot.is_file():
            print(browser_result.stdout)
            print(browser_result.stderr)
            raise SystemExit("Chromium did not produce a screenshot")
        shutil.copyfile(screenshot, target)
    embed_png_text(target, "Software", f"auditmcp {__version__}")
    print(f"wrote {target} (auditmcp {__version__})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
