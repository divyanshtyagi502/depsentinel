"""Does the description explain what the code does? Run this file to test the idea."""

import argparse
import ast
import io
import json
import subprocess
import warnings
import zipfile
from pathlib import Path

import httpx

MODEL_NAME = "sentence-transformers/all-MiniLM-L6-v2"
CAPABILITIES = {
    "network": "HTTP client for web APIs, downloading files and sending data over the network",
    "process": "command line tool that runs system commands, builds and automation",
    "secrets": "authentication, passwords, access tokens and environment configuration",
}
CACHE = Path("data/summaries.json")


def behaviours(row):
    """Which sensitive things the code does, using the dataset.csv feature names."""
    found = {"network": row["has_network"], "process": row["has_process"],
             "secrets": row["has_env_access"] or row["has_sensitive_path"]}
    return [name for name, present in found.items() if int(present)]


def summary_from_files(files):
    """Find the one-line description in PKG-INFO, METADATA or setup.py, without running anything."""
    for name, data in sorted(files, key=lambda f: len(f[0])):
        if name.split("/")[-1] in ("PKG-INFO", "METADATA"):
            for line in data.decode("utf-8", "replace").splitlines():
                if line.startswith("Summary:"):
                    text = line[8:].strip()
                    return "" if text == "UNKNOWN" else text
    for name, data in files:
        if name.split("/")[-1] != "setup.py":
            continue
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                tree = ast.parse(data)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.keyword) and node.arg == "description":
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                    return node.value.value.strip()
    return ""


def load_embedder():
    import torch
    from transformers import AutoModel, AutoTokenizer

    tokenizer = AutoTokenizer.from_pretrained(MODEL_NAME)
    model = AutoModel.from_pretrained(MODEL_NAME).eval()

    def embed(texts):
        """One vector per text: the average of its token vectors."""
        batch = tokenizer(texts, padding=True, truncation=True, max_length=128, return_tensors="pt")
        with torch.no_grad():
            tokens = model(**batch).last_hidden_state
        mask = batch["attention_mask"].unsqueeze(-1)
        pooled = (tokens * mask).sum(1) / mask.sum(1)
        return torch.nn.functional.normalize(pooled, dim=1).tolist()

    return embed


def relatedness(description, present, embed):
    """0 to 1: how closely the description matches any behaviour found in the code."""
    vectors = embed([description] + [CAPABILITIES[p] for p in present])
    return max(sum(a * b for a, b in zip(vectors[0], other)) for other in vectors[1:])


def collect_summaries(ids, dataset):
    cache = json.loads(CACHE.read_text(encoding="utf-8")) if CACHE.exists() else {}

    def git(*args):
        return subprocess.run(["git", "-C", dataset, *args], capture_output=True,
                              check=True, timeout=180).stdout

    listing = git("ls-tree", "-r", "-z", "--name-only", "HEAD", "samples/pypi/malicious_intent")
    paths = {p.split("/")[-1]: p for p in listing.decode().split("\0") if p.endswith(".zip")}
    for number, sample_id in enumerate(ids, 1):
        if sample_id in cache:
            continue
        kind, key = sample_id.split(":", 1)
        try:
            if kind == "ok":
                response = httpx.get(f"https://pypi.org/pypi/{key}/json", timeout=30)
                cache[sample_id] = response.raise_for_status().json()["info"]["summary"] or ""
            else:
                archive = io.BytesIO(git("cat-file", "blob", f"HEAD:{paths[key]}"))
                with zipfile.ZipFile(archive) as zf:
                    wanted = [i for i in zf.infolist() if i.file_size <= 1024 * 1024 and
                              i.filename.split("/")[-1] in ("PKG-INFO", "METADATA", "setup.py")]
                    files = [(i.filename, zf.read(i, pwd=b"infected")) for i in wanted[:50]]
                cache[sample_id] = summary_from_files(files)
        except (httpx.HTTPError, subprocess.SubprocessError, zipfile.BadZipFile,
                RuntimeError, NotImplementedError, KeyError, OSError):
            continue
        if number % 100 == 0:
            CACHE.write_text(json.dumps(cache), encoding="utf-8")
            print(f"{number}/{len(ids)} descriptions", flush=True)
    CACHE.write_text(json.dumps(cache), encoding="utf-8")
    return cache


def main():
    import pandas as pd
    from sklearn.metrics import roc_auc_score

    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset", required=True, help="cloned DataDog folder")
    args = parser.parse_args()

    data = pd.read_csv("data/dataset.csv").drop_duplicates("code_hash")
    summaries = collect_summaries(list(data["id"]), args.dataset)
    data = data[data["id"].isin(summaries)].copy()
    data["summary"] = data["id"].map(summaries)

    print("\nShare with NO description")
    for label, title in ((1, "malicious"), (0, "popular")):
        print(f"  {title:10} {(data[data.label == label].summary == '').mean():.0%}")

    data["present"] = data.apply(behaviours, axis=1)
    test = data[(data.summary != "") & (data.present.map(len) > 0)].copy()
    embed = load_embedder()
    test["score"] = [relatedness(s, p, embed) for s, p in zip(test.summary, test.present)]

    bad, good = test[test.label == 1], test[test.label == 0]
    print(f"\nPackages with a description and sensitive code: {len(bad)} malicious, {len(good)} popular")
    print(f"AUC of mismatch: {roc_auc_score(test.label, -test.score):.2f}   (0.50 means useless)")
    print("\nFlag as mismatch when relatedness is below:")
    for threshold in (0.05, 0.10, 0.15, 0.20, 0.30):
        print(f"  {threshold:.2f}: malicious {(bad.score < threshold).mean():4.0%}   "
              f"popular {(good.score < threshold).mean():4.0%}")


if __name__ == "__main__":
    main()