from datetime import datetime, timezone

from depsentinel.metadata import extract_features, find_signals

NOW = datetime(2026, 1, 11, tzinfo=timezone.utc)


def fake(upload_time, **info):
    return {"info": info, "releases": {"1.0": [{"upload_time_iso_8601": upload_time}]}}


def test_new_bare_package_raises_signals():
    features = extract_features(fake("2026-01-01T00:00:00Z"), now=NOW)
    assert features["age_days"] == 10
    assert len(find_signals(features)) == 5


def test_established_package_is_quiet():
    data = fake(
        "2020-01-01T00:00:00Z",
        author="Someone",
        description="x" * 500,
        project_urls={"Source": "https://github.com/a/b"},
    )
    data["releases"]["1.1"] = data["releases"]["1.0"]
    assert find_signals(extract_features(data, now=NOW)) == []