"""Build data/dataset.csv. Malware is decrypted in memory and only parsed, never saved or run."""

import argparse
import csv
import hashlib
import io
import random
import subprocess
import tempfile
import zipfile
import zlib
from pathlib import Path

import httpx

from depsentinel.features import to_features
from depsentinel.fetcher import FetchError, fetch
from depsentinel.static import MAX_SOURCE, analyze_source
from depsentinel.typosquat import load_popular

OUTPUT = Path("data/dataset.csv")
COLUMNS = ["id", "label", "date", "code_hash", "py_files", *to_features([])]


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], capture_output=True, check=True, timeout=180).stdout


def list_malicious(repo):
    listing = git(repo, "ls-tree", "-r", "-z", "--name-only", "HEAD", "samples/pypi/malicious_intent")
    return sorted(p for p in listing.decode("utf-8").split("\0") if p.endswith(".zip"))


def read_malicious(repo, path):
    """Fetch one sample from Git straight into memory: no checkout, no file on disk."""
    archive = io.BytesIO(git(repo, "cat-file", "blob", f"HEAD:{path}"))
    with zipfile.ZipFile(archive) as zf:
        wanted = [i for i in zf.infolist() if i.filename.endswith(".py") and i.file_size <= MAX_SOURCE]
        return [(i.filename, zf.read(i, pwd=b"infected")) for i in wanted[:500]]


def read_benign(name):
    with tempfile.TemporaryDirectory() as workdir:
        fetch(name, workdir)
        root = Path(workdir) / "source"
        return [(p.relative_to(root).as_posix(), p.read_bytes())
                for p in sorted(root.rglob("*.py")) if p.stat().st_size <= MAX_SOURCE][:500]


def make_row(sample_id, label, date, package, files):
    findings, hashes = [], []
    for name, source in files:
        try:
            findings += analyze_source(source, name)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            continue
        # Ignore the package name, so renamed copies of one attack look identical.
        hashes.append(hashlib.sha256(source.replace(package.encode(), b"")).hexdigest())
    if not hashes:
        return None
    code_hash = hashlib.sha256("".join(sorted(hashes)).encode()).hexdigest()[:16]
    return {"id": sample_id, "label": label, "date": date, "code_hash": code_hash,
            "py_files": len(hashes), **to_features(findings)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("dataset", help="folder of the cloned DataDog repository")
    parser.add_argument("--n", type=int, default=500, help="samples per class")
    args = parser.parse_args()

    OUTPUT.parent.mkdir(exist_ok=True)
    done = set()
    if OUTPUT.exists():  # rerunning continues where you stopped
        with OUTPUT.open(newline="", encoding="utf-8") as f:
            done = {row["id"] for row in csv.DictReader(f)}

    rng = random.Random(42)
    zips = list_malicious(args.dataset)
    if not zips:
        parser.error("No malicious samples found. Check the dataset folder.")
    rng.shuffle(zips)
    popular = load_popular()
    benign = rng.sample(popular, min(args.n, len(popular)))
    jobs = []
    for path in zips[:args.n]:
        *_, package, _version, filename = path.split("/")
        read = lambda path=path: read_malicious(args.dataset, path)
        jobs.append((f"mal:{filename}", 1, filename[:10], package, read))
    jobs += [(f"ok:{n}", 0, "", n, lambda n=n: read_benign(n)) for n in benign]

    new_file, failed = not OUTPUT.exists(), 0
    with OUTPUT.open("a", newline="", encoding="utf-8") as out:
        writer = csv.DictWriter(out, COLUMNS)
        if new_file:
            writer.writeheader()
        for number, (sample_id, label, date, package, read) in enumerate(jobs, 1):
            if sample_id in done:
                continue
            try:
                row = make_row(sample_id, label, date, package, read())
            except (FetchError, httpx.HTTPError, zipfile.BadZipFile, zlib.error,
                    RuntimeError, NotImplementedError, OSError, subprocess.SubprocessError):
                row = None
            if row:
                writer.writerow(row)
                out.flush()
            else:
                failed += 1
            if number % 25 == 0:
                print(f"{number}/{len(jobs)} processed")
    print(f"Saved to {OUTPUT}. Skipped {failed} samples with no readable code.")


if __name__ == "__main__":
    main()