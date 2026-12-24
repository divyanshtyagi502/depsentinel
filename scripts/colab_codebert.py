"""Fine-tune CodeBERT on package code and compare it with XGBoost. Run on a Colab GPU.

Needs static.py and dataset.csv in the same folder. Malware is read in memory and only
parsed, never installed or run.
"""

import argparse
import ast
import io
import json
import random
import subprocess
import tarfile
import urllib.request
import warnings
import zipfile
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix, roc_auc_score
from sklearn.model_selection import train_test_split

from static import MAX_SOURCE, analyze_source

REPO_URL = "https://github.com/DataDog/malicious-software-packages-dataset"
CACHE = Path("snippets.json")
MAX_CHARS = 2000


def git(*args):
    return subprocess.run(["git", "-C", "mal", *args], capture_output=True, check=True, timeout=180).stdout


def malicious_paths():
    if not Path("mal").exists():
        subprocess.run(["git", "clone", "-q", "--depth", "1", "--no-checkout", "--filter=blob:none",
                        REPO_URL, "mal"], check=True)
    listing = git("ls-tree", "-r", "-z", "--name-only", "HEAD", "samples/pypi/malicious_intent")
    return {p.split("/")[-1]: p for p in listing.decode().split("\0") if p.endswith(".zip")}


def zip_files(blob, password=None):
    with zipfile.ZipFile(io.BytesIO(blob)) as zf:
        wanted = [i for i in zf.infolist() if i.filename.endswith(".py") and i.file_size <= MAX_SOURCE]
        return [(i.filename, zf.read(i, pwd=password)) for i in wanted[:500]]


def benign_files(name):
    with urllib.request.urlopen(f"https://pypi.org/pypi/{name}/json", timeout=30) as r:
        files = json.load(r)["urls"]
    info = next((f for f in files if f["packagetype"] == "sdist"), files[0])
    if info["size"] > 50 * 1024 * 1024:
        raise ValueError("too large")
    with urllib.request.urlopen(info["url"], timeout=60) as r:
        blob = r.read()
    if not info["filename"].endswith(".tar.gz"):
        return zip_files(blob)
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tar:
        found = []
        for m in tar:
            if m.isfile() and m.name.endswith(".py") and m.size <= MAX_SOURCE and len(found) < 500:
                found.append((m.name, tar.extractfile(m).read()))
        return found


def clean(source):
    """Remove comments and docstrings, so the model learns code rather than writing style."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        tree = ast.parse(source)
    for node in ast.walk(tree):
        body = getattr(node, "body", None)
        if isinstance(body, list) and body and isinstance(body[0], ast.Expr):
            if isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
                node.body = body[1:] or [ast.Pass()]
    return ast.unparse(tree)


def make_snippet(files, package):
    """CodeBERT reads only a little text, so keep the most suspicious lines, setup.py first."""
    ranked = []
    for name, source in files:
        try:
            code = clean(source)
            findings = analyze_source(code, name)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            continue
        is_setup = name.split("/")[-1] == "setup.py"
        ranked.append((is_setup, len({f["category"] for f in findings}), code, findings))
    ranked.sort(key=lambda t: (t[0], t[1]), reverse=True)
    parts = []
    for _, _, code, findings in ranked:
        lines = code.split("\n")
        wanted = sorted({i for f in findings for i in range(f["line"] - 4, f["line"] + 3)
                         if 0 <= i < len(lines)}) or range(min(30, len(lines)))
        parts.append("\n".join(lines[i][:200] for i in wanted))
        if sum(map(len, parts)) >= MAX_CHARS:
            break
    # Hide the package name, so the model cannot memorise which names are famous.
    text = "\n".join(parts)[:MAX_CHARS]
    return text.replace(package, "PKG").replace(package.replace("-", "_"), "PKG")


def prepare(data):
    cache = json.loads(CACHE.read_text()) if CACHE.exists() else {}
    paths = malicious_paths()
    for number, sample_id in enumerate(data["id"], 1):
        if sample_id in cache:
            continue
        kind, key = sample_id.split(":", 1)
        try:
            if kind == "mal":
                path = paths[key]
                files, package = zip_files(git("cat-file", "blob", f"HEAD:{path}"), b"infected"), path.split("/")[-3]
            else:
                files, package = benign_files(key), key
            cache[sample_id] = make_snippet(files, package)
        except Exception as error:
            print(f"skipped {sample_id}: {type(error).__name__}")
        if number % 50 == 0:
            CACHE.write_text(json.dumps(cache))
            print(f"{number}/{len(data)} prepared")
    CACHE.write_text(json.dumps(cache))
    return cache


def split(data):
    """The same newer-attack split as train.py."""
    y = data["label"]
    malicious = data[y == 1].sort_values("date").index
    cut = int(len(malicious) * 0.8)
    good_train, good_test = train_test_split(data[y == 0].index, test_size=0.2, random_state=42)
    return np.concatenate([malicious[:cut], good_train]), np.concatenate([malicious[cut:], good_test])


def report(name, y, probability):
    tn, fp, fn, tp = confusion_matrix(y, probability >= 0.5, labels=[0, 1]).ravel()
    precision = tp / (tp + fp) if tp + fp else 0
    print(f"{name:20} precision={precision:.2f} recall={tp / (tp + fn):.2f} "
          f"false_alarms={fp / (fp + tn):.2f} auc={roc_auc_score(y, probability):.2f}")


def codebert(texts, labels, train, test):
    import torch
    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    random.seed(42)
    torch.manual_seed(42)
    device = "cuda" if torch.cuda.is_available() else "cpu"
    if device == "cpu":
        raise SystemExit("No GPU. In Colab choose Runtime > Change runtime type > T4 GPU.")
    tokenizer = AutoTokenizer.from_pretrained("microsoft/codebert-base")
    model = AutoModelForSequenceClassification.from_pretrained("microsoft/codebert-base", num_labels=2).to(device)

    def encode(rows):
        return tokenizer([texts[i] for i in rows], truncation=True, max_length=512,
                         padding=True, return_tensors="pt").to(device)

    epochs, batch = 3, 16
    optimizer = torch.optim.AdamW(model.parameters(), lr=2e-5)
    order = list(train)
    for epoch in range(epochs):
        model.train()
        random.shuffle(order)
        total = 0.0
        for start in range(0, len(order), batch):
            rows = order[start:start + batch]
            target = torch.tensor([labels[i] for i in rows], device=device)
            loss = model(**encode(rows), labels=target).loss
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            optimizer.zero_grad()
            total += loss.item() * len(rows)
        print(f"epoch {epoch + 1}: average loss {total / len(order):.3f}")

    model.eval()
    probabilities = []
    with torch.no_grad():
        for start in range(0, len(test), batch):
            logits = model(**encode(list(test[start:start + batch]))).logits
            probabilities += logits.softmax(-1)[:, 1].cpu().tolist()
    model.save_pretrained("codebert_model")
    tokenizer.save_pretrained("codebert_model")
    return np.array(probabilities)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--prepare-only", action="store_true", help="build snippets, no training")
    args = parser.parse_args()

    data = pd.read_csv("dataset.csv").drop_duplicates("code_hash").reset_index(drop=True)
    snippets = prepare(data)
    data = data[data["id"].map(lambda i: bool(snippets.get(i)))].reset_index(drop=True)
    print(f"{len(data)} samples with code: {data['label'].sum()} malicious")
    if args.prepare_only:
        return

    from xgboost import XGBClassifier

    y = data["label"]
    train, test = split(data)
    features = [c for c in data.columns if c.startswith(("has_", "setup_")) or c in
                ("decode_and_exec", "secrets_and_network")]
    xgb = XGBClassifier(n_estimators=200, max_depth=3, learning_rate=0.05,
                        scale_pos_weight=(y[train] == 0).sum() / (y[train] == 1).sum())
    xgb.fit(data.loc[train, features], y[train])
    xgb_probability = xgb.predict_proba(data.loc[test, features])[:, 1]
    bert_probability = codebert([snippets[i] for i in data["id"]], list(y), train, test)

    print(f"\nNewer-attack test ({len(test)} packages)")
    report("XGBoost", y[test], xgb_probability)
    report("CodeBERT", y[test], bert_probability)
    report("Average of both", y[test], (xgb_probability + bert_probability) / 2)


if __name__ == "__main__":
    main()