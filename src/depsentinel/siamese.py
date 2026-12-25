"""Character-level Siamese network: similar-looking package names get similar vectors."""

import argparse
import json
import random
import subprocess
from pathlib import Path

import httpx
import torch
from torch import nn
from torch.nn import functional as F

from depsentinel.typosquat import SOURCE, check_name, normalize

CHARS = "abcdefghijklmnopqrstuvwxyz0123456789-"
MAX_LEN = 40
MODEL = Path("models/siamese.pt")
FULL_LIST = Path("data/top_packages_full.json")


def load_ranked():
    if not FULL_LIST.exists():
        rows = httpx.get(SOURCE, timeout=30).raise_for_status().json()["rows"]
        FULL_LIST.parent.mkdir(exist_ok=True)
        FULL_LIST.write_text(json.dumps([normalize(r["project"]) for r in rows]), encoding="utf-8")
    return json.loads(FULL_LIST.read_text(encoding="utf-8"))


def make_typo(name, rng):
    """Copy the tricks attackers use. Returns (kind, fake_name)."""
    i = rng.randrange(len(name))
    letter = rng.choice("abcdefghijklmnopqrstuvwxyz")
    look_alike = name
    for old, new in rng.sample([("l", "1"), ("o", "0"), ("i", "l"), ("m", "rn"), ("s", "z")], 5):
        if old in name:
            look_alike = name.replace(old, new, 1)
            break
    words = name.split("-")
    options = [
        ("swap", name[:i] + name[i + 1:i + 2] + name[i:i + 1] + name[i + 2:]),
        ("delete", name[:i] + name[i + 1:]),
        ("insert", name[:i] + letter + name[i:]),
        ("replace", name[:i] + letter + name[i + 1:]),
        ("repeat", name[:i] + name[i] + name[i:]),
        ("look-alike", look_alike),
        ("added word", rng.choice(["python-{}", "py{}", "{}-python", "{}-utils", "{}-dev", "{}2"]).format(name)),
        ("reordered", "-".join(words[1:] + words[:1])),
    ]
    return rng.choice(options)


def encode(names):
    rows = [[CHARS.index(c) + 1 for c in n[:MAX_LEN] if c in CHARS] for n in names]
    return torch.tensor([r + [0] * (MAX_LEN - len(r)) for r in rows])


class Encoder(nn.Module):
    """One network used for both names; that sharing is what makes it 'Siamese'."""

    def __init__(self):
        super().__init__()
        self.embed = nn.Embedding(len(CHARS) + 1, 32, padding_idx=0)
        self.convs = nn.ModuleList(nn.Conv1d(32, 96, k, padding=k // 2) for k in (2, 3, 4, 5))
        self.out = nn.Linear(96 * 4 * 2, 128)

    def forward(self, ids):
        x = self.embed(ids).transpose(1, 2)
        pooled = []
        for conv in self.convs:
            y = F.relu(conv(x))
            pooled += [y.max(dim=2).values, y.mean(dim=2)]
        return F.normalize(self.out(torch.cat(pooled, dim=1)), dim=1)


def train(names, epochs):
    rng = random.Random(42)
    torch.manual_seed(42)
    model = Encoder()
    optimizer = torch.optim.Adam(model.parameters(), lr=2e-3)
    names = list(names)
    for epoch in range(1, epochs + 1):
        rng.shuffle(names)
        total, batches = 0.0, 0
        for start in range(0, len(names) - 255, 256):
            real = names[start:start + 256]
            fake = [make_typo(n, rng)[1] for n in real]
            # Each typo must be closest to its own original, not the other 255 names.
            scores = model(encode(fake)) @ model(encode(real)).T / 0.07
            loss = F.cross_entropy(scores, torch.arange(len(real)))
            optimizer.zero_grad()
            loss.backward()
            optimizer.step()
            total, batches = total + loss.item(), batches + 1
        if epoch % 10 == 0:
            print(f"epoch {epoch}: loss {total / batches:.3f}", flush=True)
    return model.eval()


@torch.no_grad()
def closest(model, queries, popular, popular_vectors):
    """For each query: (similarity, nearest popular name)."""
    values, indexes = (model(encode(queries)) @ popular_vectors.T).max(dim=1)
    return [(float(v), popular[int(i)]) for v, i in zip(values, indexes)]


def evaluate(model, popular, held_out, legit, dataset):
    with torch.no_grad():
        vectors = model(encode(popular))
    rng = random.Random(7)
    typos = []
    for name in held_out[:600]:
        kind, fake = make_typo(name, rng)
        if fake != name and fake not in popular:
            typos.append((kind, name, fake))
    tune, test = legit[:1000], legit[1000:2000]

    letters = [(t, set(t)) for t in popular]

    def baseline(names):
        flags = []
        for n in names:
            # Skip names that cannot be within 2 edits. Same verdicts, much faster.
            near = [t for t, chars in letters if abs(len(n) - len(t)) <= 2 and len(set(n) - chars) <= 2]
            flags.append(check_name(n, near)["verdict"] == "suspicious")
        return flags

    # Give the network the same false alarm rate as the baseline, so recall is comparable.
    allowed = sum(baseline(tune))
    similarities = sorted((s for s, _ in closest(model, tune, popular, vectors)), reverse=True)
    threshold = similarities[allowed]

    def network(names):
        return [s > threshold for s, _ in closest(model, names, popular, vectors)]

    fakes = [t[2] for t in typos]
    by_method = {"Edit distance": (baseline(fakes), baseline(test)),
                 "Siamese": (network(fakes), network(test))}
    by_method["Either one"] = tuple([a or b for a, b in zip(x, y)] for x, y in
                                    zip(by_method["Edit distance"], by_method["Siamese"]))

    print(f"\nThreshold {threshold:.3f}. {len(fakes)} fake names, {len(test)} real less popular names")
    for method, (caught, false_alarms) in by_method.items():
        print(f"{method:14} caught={sum(caught) / len(caught):.0%}  false_alarms={sum(false_alarms) / len(test):.1%}")
    print("\nCaught by type      edit distance   siamese")
    for kind in sorted({t[0] for t in typos}):
        rows = [i for i, t in enumerate(typos) if t[0] == kind]
        a = sum(by_method["Edit distance"][0][i] for i in rows) / len(rows)
        b = sum(by_method["Siamese"][0][i] for i in rows) / len(rows)
        print(f"  {kind:18}{a:>8.0%}{b:>13.0%}")

    if dataset:
        listing = subprocess.run(
            ["git", "-C", dataset, "ls-tree", "-d", "--name-only", "HEAD",
             "samples/pypi/malicious_intent/"], capture_output=True, check=True, text=True).stdout
        real = sorted({normalize(line.rsplit("/", 1)[-1]) for line in listing.split()} - set(popular))
        a, b = baseline(real), network(real)
        print(f"\n{len(real)} REAL malicious package names (many are not typosquats at all)")
        print(f"  Edit distance flags {sum(a)}, Siamese flags {sum(b)}, either flags "
              f"{sum(x or y for x, y in zip(a, b))}")
        extra = [n for n, x, y in zip(real, a, b) if y and not x]
        for name, (s, target) in zip(extra[:8], closest(model, extra[:8], popular, vectors) if extra else []):
            print(f"  only Siamese: {name} -> {target} ({s:.2f})")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--epochs", type=int, default=30)
    parser.add_argument("--skip-train", action="store_true", help="reuse the saved model")
    parser.add_argument("--dataset", help="cloned DataDog folder, to test on real malicious names")
    args = parser.parse_args()
    ranked = load_ranked()
    popular = [n for n in ranked[:5000] if len(n) >= 4]
    shuffled = random.Random(42).sample(popular, len(popular))
    cut = int(len(shuffled) * 0.8)
    if args.skip_train:
        model = Encoder()
        model.load_state_dict(torch.load(MODEL, weights_only=True))
        model.eval()
    else:
        model = train(shuffled[:cut], args.epochs)
        MODEL.parent.mkdir(exist_ok=True)
        torch.save(model.state_dict(), MODEL)
        print(f"Saved {MODEL}")
    legit = random.Random(3).sample(ranked[5000:], 2000)
    evaluate(model, popular, shuffled[cut:], legit, args.dataset)


if __name__ == "__main__":
    main()