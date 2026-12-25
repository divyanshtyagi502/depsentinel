"""Transparent rule-based score. The weights are starting guesses, not validated."""

WEIGHTS = {"dynamic_exec": 10, "decoding": 5, "process": 5, "network": 5,
           "env_access": 5, "sensitive_path": 10, "dynamic_import": 5}


def score(findings, typo_matches, metadata_signals, similar=None):
    reasons = []
    by_file = {}
    for f in findings:
        by_file.setdefault(f["file"], set()).add(f["category"])

    for category in sorted({f["category"] for f in findings}):
        reasons.append((WEIGHTS[category], f"Code uses {category}"))
    for file, found in by_file.items():
        if {"dynamic_exec", "decoding"} <= found:
            reasons.append((45, f"Decodes and executes hidden data in {file}"))
            break
    for file, found in by_file.items():
        in_tests = "tests" in file.split("/")[:-1]  # test suites often fake logins
        if not in_tests and "network" in found and found & {"env_access", "sensitive_path"}:
            reasons.append((20, f"Reads secrets and uses the network in {file}"))
            break
    for file, found in by_file.items():
        if file.split("/")[-1] == "setup.py" and found & {"dynamic_exec", "process", "network"}:
            reasons.append((20, "setup.py can run risky operations during installation"))
            break
    if typo_matches:
        reasons.append((30, f"Name resembles '{typo_matches[0]['package']}'"))
    elif similar:  # weaker evidence, used only when edit distance found nothing
        reasons.append((15, f"Name looks similar to '{similar}' (Siamese model)"))
    if metadata_signals:
        reasons.append((min(20, 5 * len(metadata_signals)), f"{len(metadata_signals)} metadata warnings"))

    total = min(100, sum(points for points, _ in reasons))
    verdict = "HIGH RISK" if total >= 70 else "MEDIUM RISK" if total >= 35 else "LOW RISK"
    return total, verdict, sorted(reasons, reverse=True)