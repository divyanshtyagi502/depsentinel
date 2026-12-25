"""Run every check on one package and print an explainable report."""

import sys
import tempfile
from pathlib import Path

import httpx

from depsentinel.fetcher import FetchError, fetch, get_metadata
from depsentinel.metadata import extract_features, find_signals
from depsentinel.ml import codebert_score, ml_score, models_want_review, siamese_match
from depsentinel.risk import score
from depsentinel.static import analyze_folder
from depsentinel.typosquat import check_name, load_popular


def scan(name, version=None):
    typo = check_name(name, load_popular())
    matches = typo["matches"]
    similar = siamese_match(typo["name"]) if typo["verdict"] == "no-match" else None
    try:
        data = get_metadata(name)
        if version:
            release = get_metadata(name, version)
            data = {**data, "info": release["info"], "vulnerabilities": release.get("vulnerabilities")}
        with tempfile.TemporaryDirectory() as workdir:
            package = fetch(name, workdir, version)
            findings, unparsed = analyze_folder(Path(workdir) / "source")
            deep = codebert_score(Path(workdir) / "source", name)
    except (FetchError, httpx.HTTPError) as e:
        return {"verdict": "INSUFFICIENT EVIDENCE", "error": str(e), "matches": matches,
                "similar": similar}
    signals = find_signals(extract_features(data))
    total, verdict, reasons = score(findings, matches, signals, similar)
    probability = ml_score(findings)
    # The models can raise a LOW verdict for review. They can never lower a verdict.
    if models_want_review(probability, deep) and verdict == "LOW RISK":
        verdict = "MEDIUM RISK"
    unread = len(unparsed) + len(package["skipped"])
    if verdict == "LOW RISK" and (unread or not package["python_files"]):
        verdict = "INSUFFICIENT EVIDENCE"
    return {"name": package["name"], "version": package["version"], "score": total, "verdict": verdict,
            "reasons": reasons, "findings": findings, "signals": signals, "unread": unread,
            "ml_score": probability, "codebert_score": deep}


def main():
    if len(sys.argv) not in (2, 3):
        sys.exit("Usage: python -m depsentinel.scanner <package> [version]")
    r = scan(*sys.argv[1:])
    if "error" in r:
        print(f"Verdict: {r['verdict']} ({r['error']})")
        for m in r["matches"]:
            print(f"  Did you mean '{m['package']}'?")
        if r["similar"]:
            print(f"  Possibly meant '{r['similar']}' (Siamese model)")
        return
    print(f"{r['name']} {r['version']}\nVerdict: {r['verdict']}  (score {r['score']}/100)")
    if r["ml_score"] is None:
        print("ML score: no model yet (run depsentinel.train)")
    else:
        print(f"ML score: {r['ml_score']:.2f}")
    if r["codebert_score"] is None:
        print("CodeBERT: not available")
    else:
        print(f"CodeBERT: {r['codebert_score']:.2f}")
    for points, reason in r["reasons"]:
        print(f"  +{points:<3} {reason}")
    for signal in r["signals"]:
        print(f"  metadata: {signal}")
    print(f"Unread files: {r['unread']}\nEvidence (first 8 of {len(r['findings'])}):")
    for f in r["findings"][:8]:
        print(f"  {f['file']}:{f['line']}  {f['evidence']}")


if __name__ == "__main__":
    main()