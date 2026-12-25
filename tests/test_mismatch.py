from depsentinel.mismatch import behaviours, relatedness, summary_from_files


def test_summary_is_read_without_running_code():
    assert summary_from_files([("p/PKG-INFO", b"Name: p\nSummary: Colour text\n")]) == "Colour text"
    assert summary_from_files([("p/setup.py", b"setup(name='p', description='Tiny tool')")]) == "Tiny tool"
    assert summary_from_files([("p/PKG-INFO", b"Summary: UNKNOWN\n")]) == ""


def test_relatedness_takes_the_best_match():
    row = {"has_network": 1, "has_process": 0, "has_env_access": 0, "has_sensitive_path": 1}
    assert behaviours(row) == ["network", "secrets"]
    fake = lambda texts: [[1.0, 0.0], [0.0, 1.0], [0.8, 0.6]]
    assert relatedness("x", ["network", "secrets"], fake) == 0.8