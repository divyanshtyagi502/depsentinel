"""Turn static findings into yes/no features (the same ones for training and scanning)."""

from depsentinel.risk import WEIGHTS


def to_features(findings):
    by_file = {}
    for f in findings:
        by_file.setdefault(f["file"], set()).add(f["category"])
    everywhere = set().union(*by_file.values()) if by_file else set()
    in_setup = set().union(*(c for name, c in by_file.items() if name.split("/")[-1] == "setup.py"))
    features = {f"has_{c}": int(c in everywhere) for c in WEIGHTS}
    features.update({f"setup_{c}": int(c in in_setup) for c in WEIGHTS})
    features["decode_and_exec"] = int(any({"decoding", "dynamic_exec"} <= c for c in by_file.values()))
    features["secrets_and_network"] = int(any(
        "network" in c and c & {"env_access", "sensitive_path"} for c in by_file.values()))
    return features