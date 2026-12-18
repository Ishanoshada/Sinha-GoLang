#!/usr/bin/env python3
"""Compose GitHub Release notes with benchmark tables and build artifacts.

Usage: compose_release_notes.py EXISTING_BODY OUT_FILE BENCHMARK_DIR RELEASE_DIR VERSION
"""
from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

START = "<!-- benchmark:start -->"
END = "<!-- benchmark:end -->"

PLATFORMS = [
    ("linux", "Linux (ubuntu-latest)"),
    ("windows", "Windows (windows-latest)"),
    ("macos", "macOS (macos-latest)"),
]


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def human_size(size: int) -> str:
    if size >= 1024 * 1024:
        return f"{size / (1024 * 1024):.2f} MiB"
    if size >= 1024:
        return f"{size / 1024:.1f} KiB"
    return f"{size} B"


def demote_headings(text: str) -> str:
    lines = []
    for line in text.splitlines():
        if re.match(r"^#{2,5} ", line):
            line = "##" + line
        lines.append(line)
    return "\n".join(lines)


def main() -> int:
    if len(sys.argv) != 6:
        print(__doc__, file=sys.stderr)
        return 2
    existing_path = Path(sys.argv[1])
    out_path = Path(sys.argv[2])
    bench_dir = Path(sys.argv[3])
    release_dir = Path(sys.argv[4])
    version = sys.argv[5]

    existing = existing_path.read_text(encoding="utf-8") if existing_path.exists() else ""
    existing = re.sub(re.escape(START) + r".*?" + re.escape(END), "", existing, flags=re.S)
    existing = re.sub(r"(\s*\n---)+\s*$", "", existing).strip()

    parts = [f"## \u26a1 Sinha Benchmarks & Release Artifacts (v{version})"]
    for key, title in PLATFORMS:
        md_path = bench_dir / f"benchmark-{key}.md"
        parts.append(f"### {title}")
        if md_path.exists():
            parts.append(demote_headings(md_path.read_text(encoding="utf-8").strip()))
        else:
            parts.append("_Benchmark results were not generated for this platform in this run._")

    parts.append("### iOS (ios/arm64)")
    parts.append(
        "> The `sinha-ios-arm64` executable is cross-compiled on a macOS runner with "
        "cgo and the iPhoneOS SDK. Benchmarks are not executed in CI for iOS because "
        "the artifact targets iOS devices/simulators rather than the hosted runner; "
        "run the benchmark on an iOS device or simulator for iOS numbers."
    )

    artifacts = sorted(
        p
        for p in release_dir.iterdir()
        if p.is_file() and p.suffix in {".zip", ".gz"} and p.name.startswith("sinha-")
    )
    parts.append("### Release Artifacts")
    if artifacts:
        rows = [
            "| Asset | Size | SHA-256 |",
            "| :--- | ---: | :--- |",
        ]
        for path in artifacts:
            rows.append(
                f"| `{path.name}` | {human_size(path.stat().st_size)} | `{sha256(path)}` |"
            )
        parts.append("\n".join(rows))
    else:
        parts.append("_No build artifacts were downloaded._")

    block = START + "\n" + "\n\n".join(parts) + "\n" + END
    notes = f"{existing}\n\n---\n\n{block}\n" if existing else block + "\n"
    out_path.write_text(notes, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
