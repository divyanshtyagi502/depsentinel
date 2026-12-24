"""Score findings with the trained model, if one exists."""

from pathlib import Path

import joblib
import pandas as pd

from depsentinel.features import to_features

# Only load model files you trained yourself: loading a .joblib file can run code.
MODEL = Path("models/model.joblib")


def ml_score(findings):
    if not MODEL.exists():
        return None
    model = joblib.load(MODEL)
    return float(model.predict_proba(pd.DataFrame([to_features(findings)]))[0, 1])