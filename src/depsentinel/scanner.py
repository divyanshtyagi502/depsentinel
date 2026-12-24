"""Run every check on one package and print an explainable report."""

import sys
import tempfile
from pathlib import Path

import httpx

from depsentinel.fetcher import FetchError, fetch, get_metadata
from depsentinel.metadata import extract_features, find_signals
from depsentinel.ml import ml_score
from depsentinel.risk import score
from depsentinel.static import analyze_folder
from depsentinel.typosquat import check_name, load_popular


def scan(name, version=None):
    matches = check_name(name, load_popular())["matches"]
    try:
        data = get_metadata(name)
        if version:
            release = get_metadata(name, version)
            data = {**data, "info": release["info"], "vulnerabilities": release.get("vulnerabilities")}
        with tempfile.TemporaryDirectory() as workdir:
            package = fetch(name, workdir, version)
            findings, unparsed = analyze_folder(Path(workdir) / "source")
    except (FetchError, httpx.HTTPError) as e:
        return {"verdict": "INSUFFICIENT EVIDENCE", "error": str(e), "matches": matches}
    signals = find_signals(extract_features(data))
    total, verdict, reasons = score(findings, matches, signals)
    probability = ml_score(findings)
    # The model can raise a LOW verdict for review. It can never lower a verdict.
    if probability is not None and probability >= 0.8 and verdict == "LOW RISK":
        verdict = "MEDIUM RISK"
    unread = len(unparsed) + len(package["skipped"])
    if verdict == "LOW RISK" and (unread or not package["python_files"]):
        verdict = "INSUFFICIENT EVIDENCE"
    return {"name": package["name"], "version": package["version"], "score": total, "verdict": verdict,
            "reasons": reasons, "findings": findings, "signals": signals, "unread": unread,
            "ml_score": probability}


def main():
    if len(sys.argv) not in (2, 3):
        sys.exit("Usage: python -m depsentinel.scanner <package> [version]")
    r = scan(*sys.argv[1:])
    if "error" in r:
        print(f"Verdict: {r['verdict']} ({r['error']})")
        for m in r["matches"]:
            print(f"  Did you mean '{m['package']}'?")
        return
    print(f"{r['name']} {r['version']}\nVerdict: {r['verdict']}  (score {r['score']}/100)")
    if r["ml_score"] is None:
        print("ML score: no model yet (run depsentinel.train)")
    else:
        print(f"ML score: {r['ml_score']:.2f}")
    for points, reason in r["reasons"]:
        print(f"  +{points:<3} {reason}")
    for signal in r["signals"]:
        print(f"  metadata: {signal}")
    print(f"Unread files: {r['unread']}\nEvidence (first 8 of {len(r['findings'])}):")
    for f in r["findings"][:8]:
        print(f"  {f['file']}:{f['line']}  {f['evidence']}")


if __name__ == "__main__":
    main()