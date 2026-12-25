"""Score a package with the trained models, if they exist."""

from functools import lru_cache
from pathlib import Path

import joblib
import pandas as pd

from depsentinel.features import to_features
from depsentinel.snippet import make_snippet
from depsentinel.static import MAX_SOURCE
from depsentinel.typosquat import normalize

# Only load model files you trained yourself: loading a .joblib file can run code.
MODEL = Path("models/model.joblib")
CODEBERT = Path("models/codebert_model")
SIAMESE = Path("models/siamese.pt")
SIAMESE_THRESHOLD = 0.80  # close to the value measured during evaluation


def ml_score(findings):
    if not MODEL.exists():
        return None
    model = joblib.load(MODEL)
    return float(model.predict_proba(pd.DataFrame([to_features(findings)]))[0, 1])


@lru_cache(maxsize=1)
def _load_codebert():
    """Load once and reuse, because the model is large."""
    try:
        from transformers import AutoModelForSequenceClassification, AutoTokenizer
    except ImportError:
        return None
    tokenizer = AutoTokenizer.from_pretrained(CODEBERT, local_files_only=True)
    model = AutoModelForSequenceClassification.from_pretrained(CODEBERT, local_files_only=True)
    return tokenizer, model.eval()


def codebert_score(folder, package):
    """Runs on the CPU. Returns None if the model or its libraries are missing."""
    if not (CODEBERT / "config.json").exists() or _load_codebert() is None:
        return None
    import torch

    folder = Path(folder)
    files = [(p.relative_to(folder).as_posix(), p.read_bytes())
             for p in sorted(folder.rglob("*.py")) if p.stat().st_size <= MAX_SOURCE][:500]
    text = make_snippet(files, normalize(package))
    if not text:
        return None
    tokenizer, model = _load_codebert()
    batch = tokenizer(text, truncation=True, max_length=512, return_tensors="pt")
    with torch.no_grad():
        return float(model(**batch).logits.softmax(-1)[0, 1])


@lru_cache(maxsize=1)
def _load_siamese():
    try:
        import torch

        from depsentinel import siamese
    except ImportError:
        return None
    model = siamese.Encoder()
    model.load_state_dict(torch.load(SIAMESE, weights_only=True))
    model.eval()
    popular = [n for n in siamese.load_ranked()[:5000] if len(n) >= 4]
    with torch.no_grad():
        vectors = model(siamese.encode(popular))
    return siamese, model, popular, vectors


def siamese_match(name):
    """The popular package this name resembles, or None."""
    if not SIAMESE.exists() or _load_siamese() is None:
        return None
    siamese, model, popular, vectors = _load_siamese()
    if name in popular:
        return None
    similarity, target = siamese.closest(model, [name], popular, vectors)[0]
    return target if similarity >= SIAMESE_THRESHOLD else None


def models_want_review(xgboost, codebert):
    """With both models use their average; with XGBoost alone demand a higher score."""
    if xgboost is None:
        return False
    if codebert is None:
        return xgboost >= 0.8
    return (xgboost + codebert) / 2 >= 0.5