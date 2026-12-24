"""Collect extra evidence for doubtful packages. Code is read as text, never run."""

import tempfile
from pathlib import Path

from depsentinel.fetcher import choose_archive, download, extract, get_metadata
from depsentinel.risk import WEIGHTS, score
from depsentinel.static import analyze_folder


def _unpack(info, folder):
    source = Path(folder) / "source"
    extract(download(info, folder), source)
    return source


def snippets(source, findings, limit=5):
    """Show the most important suspicious lines, setup.py first."""
    ordered = sorted(findings, key=lambda f: (not f["file"].endswith("setup.py"), -WEIGHTS[f["category"]]))
    result, seen = [], set()
    for f in ordered:
        key = (f["file"], f["line"])
        if key in seen:
            continue
        seen.add(key)
        text = (source / f["file"]).read_text(encoding="utf-8", errors="replace")
        line = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")[f["line"] - 1]
        # Remove control characters so package code cannot mess with your terminal.
        code = "".join(c if c.isprintable() else " " for c in line.strip())[:120]
        result.append(f"{f['file']}:{f['line']}  {code}")
        if len(result) == limit:
            break
    return result


def investigate(name, version, findings):
    files = get_metadata(name, version)["urls"]
    primary = choose_archive({"urls": files})
    evidence = {"snippets": [], "wheel_only": [], "wheel_score": None}
    with tempfile.TemporaryDirectory() as folder:
        evidence["snippets"] = snippets(_unpack(primary, folder), findings)
    # pip usually installs the wheel, which can differ from the source archive.
    wheels = [f for f in files if f["filename"].endswith(".whl")]
    if wheels and not primary["filename"].endswith(".whl"):
        wheels.sort(key=lambda f: not f["filename"].endswith("none-any.whl"))
        with tempfile.TemporaryDirectory() as folder:
            wheel_findings, _ = analyze_folder(_unpack(wheels[0], folder))
        known = {f["category"] for f in findings}
        evidence["wheel_only"] = sorted({f["category"] for f in wheel_findings} - known)
        evidence["wheel_score"] = score(wheel_findings, [], [])[0]
    return evidence