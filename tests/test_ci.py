from depsentinel.ci import decide, pinned_version, read_requirements
from packaging.requirements import Requirement


def test_requirements_file_is_read(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_text("# note\nrequests==2.0  # pinned\n-r other.txt\n\nflask>=2\n")
    assert read_requirements(path) == ["requests==2.0", "flask>=2"]
    assert pinned_version(Requirement("requests==2.0")) == "2.0"
    assert pinned_version(Requirement("flask>=2")) is None


def test_what_fails_the_build():
    assert decide({"verdict": "HIGH RISK"}) == "error"
    assert decide({"verdict": "INSUFFICIENT EVIDENCE", "error": "x", "matches": [{}]}) == "error"
    assert decide({"verdict": "MEDIUM RISK"}) == "warning"
    assert decide({"verdict": "LOW RISK"}) is None