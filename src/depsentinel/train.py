"""Compare the rule score, Logistic Regression and XGBoost on data/dataset.csv."""

from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, roc_auc_score
from sklearn.model_selection import StratifiedKFold, cross_val_predict, train_test_split
from xgboost import XGBClassifier

from depsentinel.features import to_features
from depsentinel.risk import WEIGHTS

FEATURES = list(to_features([]))


def rule_score(row):
    """The same weights as risk.py, using code features only."""
    total = sum(w * row[f"has_{c}"] for c, w in WEIGHTS.items())
    total += 45 * row["decode_and_exec"] + 20 * row["secrets_and_network"]
    total += 20 * int(any(row[f"setup_{c}"] for c in ("dynamic_exec", "process", "network")))
    return min(100, total) / 100


def report(name, y, probability, threshold=0.5):
    tn, fp, fn, tp = confusion_matrix(y, probability >= threshold, labels=[0, 1]).ravel()
    recall, false_alarms = tp / (tp + fn), fp / (fp + tn)
    precision = tp / (tp + fp) if tp + fp else 0
    print(f"{name:20} precision={precision:.2f} recall={recall:.2f} "
          f"false_alarms={false_alarms:.2f} auc={roc_auc_score(y, probability):.2f}")


def make_models(y):
    return {
        "Logistic Regression": LogisticRegression(class_weight="balanced", max_iter=1000),
        "XGBoost": XGBClassifier(n_estimators=200, max_depth=3, learning_rate=0.05,
                                 scale_pos_weight=(y == 0).sum() / (y == 1).sum()),
        # Monotonic: switching a feature on can never lower the score.
        "XGBoost monotonic": XGBClassifier(n_estimators=200, max_depth=3, learning_rate=0.05,
                                           scale_pos_weight=(y == 0).sum() / (y == 1).sum(),
                                           monotone_constraints=tuple([1] * len(FEATURES))),
    }


def main():
    data = pd.read_csv("data/dataset.csv")
    before = len(data)
    data = data.drop_duplicates("code_hash").reset_index(drop=True)
    X, y = data[FEATURES], data["label"]
    print(f"{before} rows, {before - len(data)} duplicates removed: "
          f"{(y == 1).sum()} malicious, {(y == 0).sum()} popular\n")
    rules = data.apply(rule_score, axis=1).to_numpy()

    print("TEST 1: 5-fold cross-validation")
    report("Rules (score >= 35)", y, rules, 0.35)
    folds = StratifiedKFold(5, shuffle=True, random_state=42)
    for name, model in make_models(y).items():
        report(name, y, cross_val_predict(model, X, y, cv=folds, method="predict_proba")[:, 1])

    print("\nTEST 2: train on older malware, test on newer")
    malicious = data[y == 1].sort_values("date").index
    cut = int(len(malicious) * 0.8)
    good_train, good_test = train_test_split(data[y == 0].index, test_size=0.2, random_state=42)
    train = np.concatenate([malicious[:cut], good_train])
    test = np.concatenate([malicious[cut:], good_test])
    report("Rules (score >= 35)", y[test], rules[test], 0.35)
    for name, model in make_models(y[train]).items():
        model.fit(X.loc[train], y[train])
        report(name, y[test], model.predict_proba(X.loc[test])[:, 1])

    # The scanner uses plain XGBoost, retrained on all the data.
    Path("models").mkdir(exist_ok=True)
    joblib.dump(make_models(y)["XGBoost"].fit(X, y), "models/model.joblib")
    print("\nSaved models/model.joblib")

    model = make_models(y)["Logistic Regression"].fit(X, y)
    print("\nStrongest Logistic Regression weights (+ means more suspicious)")
    for weight, feature in sorted(zip(model.coef_[0], FEATURES), key=lambda t: -abs(t[0]))[:6]:
        print(f"  {feature:24} {weight:+.2f}")


if __name__ == "__main__":
    main()