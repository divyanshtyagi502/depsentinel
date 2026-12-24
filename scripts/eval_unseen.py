"""False alarm test on less popular packages that the models never saw. Run on Colab.

Needs colab_codebert.py, static.py, dataset.csv and the codebert_model folder (or a copy
in Google Drive). Package code is only read as text, never installed or run.
"""

import argparse
import json
import random
import re
import urllib.request
from pathlib import Path

import numpy as np
import pandas as pd
from xgboost import XGBClassifier

from colab_codebert import benign_files, make_snippet
from static import analyze_source

LIST_URL = "https://raw.githubusercontent.com/hugovk/top-pypi-packages/main/top-pypi-packages.min.json"


def normalize(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def to_features(files, columns):
    by_file = {}
    for name, source in files:
        try:
            for f in analyze_source(source, name):
                by_file.setdefault(name, set()).add(f["category"])
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            continue
    everywhere = set().union(*by_file.values()) if by_file else set()
    setups = [c for name, c in by_file.items() if name.split("/")[-1] == "setup.py"]
    in_setup = set().union(*setups) if setups else set()
    row = {}
    for column in columns:
        if column.startswith("has_"):
            row[column] = int(column[4:] in everywhere)
        elif column.startswith("setup_"):
            row[column] = int(column[6:] in in_setup)
    row["decode_and_exec"] = int(any({"decoding", "dynamic_exec"} <= c for c in by_file.values()))
    row["secrets_and_network"] = int(any(
        "network" in c and c & {"env_access", "sensitive_path"} for c in by_file.values()))
    return row


def codebert_scores(texts):
    import torch
    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    places = [Path("codebert_model"), Path("drive/MyDrive/codebert_model")]
    folder = next((p for p in places if (p / "config.json").exists()), None)
    if folder is None:
        raise SystemExit("codebert_model not found. Mount Google Drive first.")
    device = "cuda" if torch.cuda.is_available() else "cpu"
    tokenizer = AutoTokenizer.from_pretrained(folder)
    model = AutoModelForSequenceClassification.from_pretrained(folder).to(device).eval()
    scores = []
    with torch.no_grad():
        for start in range(0, len(texts), 16):
            batch = tokenizer(texts[start:start + 16], truncation=True, max_length=512,
                              padding=True, return_tensors="pt").to(device)
            scores += model(**batch).logits.softmax(-1)[:, 1].cpu().tolist()
    return np.array(scores)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--n", type=int, default=300)
    parser.add_argument("--skip-codebert", action="store_true")
    args = parser.parse_args()

    data = pd.read_csv("dataset.csv").drop_duplicates("code_hash")
    used = {i.split(":", 1)[1] for i in data["id"] if i.startswith("ok:")}
    with urllib.request.urlopen(LIST_URL, timeout=30) as r:
        ranked = [normalize(row["project"]) for row in json.load(r)["rows"]]
    pool = [n for n in ranked[5000:] if n not in used]
    if not pool:
        raise SystemExit("The package list has nothing below rank 5000.")
    print(f"{len(pool)} candidate packages")

    columns = [c for c in data.columns if c.startswith(("has_", "setup_")) or c in
               ("decode_and_exec", "secrets_and_network")]
    names, rows, texts = [], [], []
    for name in random.Random(7).sample(pool, min(args.n, len(pool))):
        try:
            files = benign_files(name)
            text = make_snippet(files, name)
        except Exception:
            continue
        if not text:
            continue
        names.append(name)
        rows.append(to_features(files, columns))
        texts.append(text)
        if len(names) % 50 == 0:
            print(f"{len(names)} prepared")

    y = data["label"]
    xgb = XGBClassifier(n_estimators=200, max_depth=3, learning_rate=0.05,
                        scale_pos_weight=(y == 0).sum() / (y == 1).sum())
    xgb.fit(data[columns], y)
    scores = {"XGBoost": xgb.predict_proba(pd.DataFrame(rows)[columns])[:, 1]}
    if not args.skip_codebert:
        scores["CodeBERT"] = codebert_scores(texts)
        scores["Average of both"] = (scores["XGBoost"] + scores["CodeBERT"]) / 2

    print(f"\nFalse alarms on {len(names)} unseen, less popular packages")
    for model, s in scores.items():
        for threshold in (0.5, 0.8):
            flagged = int((s >= threshold).sum())
            print(f"{model:16} score >= {threshold}: {flagged:3} flagged ({flagged / len(names):.1%})")
    last = list(scores.values())[-1]
    print("\nHighest scoring (check these by hand):")
    for i in np.argsort(-last)[:8]:
        print(f"  {names[i]:35} {last[i]:.2f}")


if __name__ == "__main__":
    main()