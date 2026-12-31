#!/usr/bin/env python3
"""Catch stale version, screenshot, or benchmark-date claims in the docs."""

from __future__ import annotations

import json
import re
import struct
import sys
import tomllib
from datetime import date, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def png_text_chunks(path: Path) -> dict[str, str]:
    data = path.read_bytes()
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError(f"{path} is not a PNG")
    texts: dict[str, str] = {}
    pos = 8
    while pos + 12 <= len(data):
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        kind = data[pos + 4 : pos + 8]
        payload = data[pos + 8 : pos + 8 + length]
        pos += 12 + length
        if kind == b"tEXt":
            key, _, value = payload.partition(b"\x00")
            texts[key.decode("latin1")] = value.decode("latin1")
    return texts


def main() -> int:
    errors: list[str] = []
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    version = str(project["project"]["version"])
    benchmark = json.loads(
        (ROOT / "benchmarks" / "results" / "benchmark.json").read_text(encoding="utf-8")
    )
    bench_version = str(benchmark.get("tool", {}).get("version", ""))
    if bench_version != version:
        errors.append(f"benchmark.json version {bench_version!r} != project version {version!r}")

    preview = ROOT / "docs" / "assets" / "report-preview.png"
    if not preview.is_file():
        errors.append("docs/assets/report-preview.png is missing")
    else:
        software = png_text_chunks(preview).get("Software", "")
        if software != f"auditmcp {version}":
            errors.append(
                f"report preview metadata {software!r} != 'auditmcp {version}' "
                "(run scripts/render_report_preview.py)"
            )

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    if "docs/assets/report-preview.png" not in readme:
        errors.append("README.md does not reference docs/assets/report-preview.png")

    bench_text = (ROOT / "docs" / "BENCHMARKS.md").read_text(encoding="utf-8")
    verification_text = (ROOT / "docs" / "VERIFICATION.md").read_text(encoding="utf-8")
    bench_match = re.search(
        r"Recorded by `benchmarks/run_bench\.py --runs 3` on (\d{4}-\d{2}-\d{2})", bench_text
    )
    verification_match = re.search(r"\*\*Date:\*\* (\d{4}-\d{2}-\d{2})", verification_text)
    if not bench_match:
        errors.append("docs/BENCHMARKS.md has no 'Recorded ... on YYYY-MM-DD' line")
    if not verification_match:
        errors.append("docs/VERIFICATION.md has no **Date:** YYYY-MM-DD line")
    if bench_match and verification_match:
        bench_date = date.fromisoformat(bench_match.group(1))
        verification_date = date.fromisoformat(verification_match.group(1))
        if bench_date != verification_date:
            errors.append(f"benchmark date {bench_date} != verification date {verification_date}")
        generated = benchmark.get("generated_at")
        if isinstance(generated, str):
            try:
                measured = datetime.fromisoformat(generated.replace("Z", "+00:00")).date()
            except ValueError:
                errors.append(f"benchmark generated_at is not ISO-8601: {generated!r}")
            else:
                if abs((measured - bench_date).days) > 1:
                    errors.append(
                        f"benchmark generated_at date {measured} is not within one day of "
                        f"documented date {bench_date}"
                    )
    digest = str(benchmark.get("metrics", {}).get("determinism_digest", ""))
    if digest and digest not in bench_text:
        errors.append("benchmark determinism digest is not recorded in docs/BENCHMARKS.md")

    call_results_path = ROOT / "benchmarks" / "results" / "call-layer.json"
    if not call_results_path.is_file():
        errors.append("benchmarks/results/call-layer.json is missing")
    else:
        call_results = json.loads(call_results_path.read_text(encoding="utf-8"))
        call_version = str(call_results.get("tool", {}).get("version", ""))
        if call_version != version:
            errors.append(
                f"call-layer.json version {call_version!r} != project version {version!r}"
            )

    for asset in (
        ROOT / "docs" / "assets" / "call-layer-evidence.png",
        ROOT / "docs" / "assets" / "call-layer-evidence.html",
        ROOT / "docs" / "assets" / "auditmcp-call-layer-codex-ui.mp4",
        ROOT / "docs" / "assets" / "social-card.png",
        ROOT / "docs" / "assets" / "auditmcp-4.2.1-brief.pdf",
        ROOT / "docs" / "assets" / "auditmcp-icon.png",
        ROOT / "docs" / "CALL_LAYER.md",
        ROOT / "docs" / "SECURITY_REVIEW_4.0.1.md",
        ROOT / "docs" / "SECURITY_REVIEW_4.2.1.md",
        ROOT / "docs" / "ADOPTION.md",
        ROOT / "docs" / "blog" / "call-layer.html",
        ROOT / "docs" / "llms.txt",
        ROOT / "docs" / "robots.txt",
        ROOT / "docs" / "sitemap.xml",
    ):
        if not asset.is_file():
            errors.append(f"{asset.relative_to(ROOT)} is missing")

    if "docs/assets/auditmcp-call-layer-codex-ui.mp4" not in readme:
        errors.append("README.md does not reference the call-layer UI video")
    if "docs/CALL_LAYER.md" not in readme:
        errors.append("README.md does not reference docs/CALL_LAYER.md")

    server_card = ROOT / "server.json"
    catalog_path = ROOT / "docs" / ".well-known" / "ai-catalog.json"
    try:
        server_doc = json.loads(server_card.read_text(encoding="utf-8"))
        catalog_doc = json.loads(catalog_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        errors.append(f"registry catalog metadata is unreadable: {exc}")
    else:
        if server_doc.get("name") != "io.github.sushant-me/auditmcp-guard-demo":
            errors.append("server.json has an unexpected registry name")
        if str(server_doc.get("version")) != version:
            errors.append("server.json version does not match the package version")
        entries = catalog_doc.get("entries")
        if not isinstance(entries, list) or not any(
            isinstance(entry, dict)
            and isinstance(entry.get("data"), dict)
            and entry["data"].get("name") == "io.github.sushant-me/auditmcp-guard-demo"
            for entry in entries
        ):
            errors.append("docs/.well-known/ai-catalog.json does not list the registry demo")

    if errors:
        for error in errors:
            print(f"DOCS ERROR: {error}", file=sys.stderr)
        return 1
    print(
        f"documentation consistency: OK (version {version}, benchmark date {bench_match.group(1)})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
