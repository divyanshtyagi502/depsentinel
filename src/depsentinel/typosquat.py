"""Baseline typosquat check: is this name suspiciously close to a popular one?"""

import json
import re
import sys
from pathlib import Path

import httpx

SOURCE = "https://raw.githubusercontent.com/hugovk/top-pypi-packages/main/top-pypi-packages.min.json"
CACHE = Path("data/top_packages.json")
TOP_N = 5000


def normalize(name):
    """PyPI treats 'My_Package', 'my.package' and 'my-package' as the same name."""
    return re.sub(r"[-_.]+", "-", name).lower()


def load_popular():
    """Return popular names, most downloaded first. Downloads the list only once."""
    if not CACHE.exists():
        response = httpx.get(SOURCE, timeout=30)
        response.raise_for_status()
        names = [normalize(row["project"]) for row in response.json()["rows"][:TOP_N]]
        CACHE.parent.mkdir(exist_ok=True)
        CACHE.write_text(json.dumps(names), encoding="utf-8")
    return json.loads(CACHE.read_text(encoding="utf-8"))


def distance(a, b):
    """Edits needed to turn a into b: insert, delete, replace, or swap neighbours."""
    d = [[i + j if i * j == 0 else 0 for j in range(len(b) + 1)] for i in range(len(a) + 1)]
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = a[i - 1] != b[j - 1]
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[-1][-1]


def check_name(name, popular):
    name = normalize(name)
    if name in popular:
        return {"name": name, "verdict": "popular", "matches": []}
    matches = []
    for rank, target in enumerate(popular, 1):
        reordered = sorted(name.split("-")) == sorted(target.split("-"))
        if not reordered and abs(len(name) - len(target)) > 2:
            continue
        edits = distance(name, target)
        close = (edits == 1 and len(target) >= 4) or (edits == 2 and len(target) >= 8)
        if close or reordered:
            matches.append({
                "package": target,
                "edits": edits,
                "similarity": round(max(0, 1 - edits / max(len(name), len(target))), 3),
                "rank": rank,
            })
    matches.sort(key=lambda m: (m["edits"], m["rank"]))
    return {"name": name, "verdict": "suspicious" if matches else "no-match", "matches": matches[:3]}


def main():
    if len(sys.argv) != 2:
        sys.exit("Usage: python -m depsentinel.typosquat <package>")
    result = check_name(sys.argv[1], load_popular())
    print(f"{result['name']}: {result['verdict']}")
    for m in result["matches"]:
        print(f"  looks like {m['package']} (edits={m['edits']}, similarity={m['similarity']})")


if __name__ == "__main__":
    main()