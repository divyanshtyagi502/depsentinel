"""Turn PyPI metadata into simple features and human-readable warning signals."""

import sys
from datetime import datetime, timezone

import httpx

from depsentinel.fetcher import FetchError, get_metadata

REPO_HOSTS = ("github.com", "gitlab.com", "bitbucket.org", "codeberg.org")


def extract_features(data, now=None):
    now = now or datetime.now(timezone.utc)
    info = data["info"]
    uploads = [
        datetime.fromisoformat(f["upload_time_iso_8601"].replace("Z", "+00:00"))
        for files in data.get("releases", {}).values()
        for f in files
    ]
    links = list((info.get("project_urls") or {}).values()) + [info.get("home_page") or ""]
    people = ("author", "author_email", "maintainer", "maintainer_email")
    return {
        "age_days": (now - min(uploads)).days if uploads else None,
        "days_since_last_upload": (now - max(uploads)).days if uploads else None,
        "release_count": sum(1 for files in data.get("releases", {}).values() if files),
        "dependency_count": sum(1 for d in info.get("requires_dist") or [] if "extra ==" not in d),
        "description_length": len(info.get("description") or ""),
        "has_repo_link": any(host in url.lower() for url in links for host in REPO_HOSTS),
        "has_author": any(info.get(key) for key in people),
        "is_yanked": bool(info.get("yanked")),
        "known_vulnerabilities": len(data.get("vulnerabilities") or []),
    }


def find_signals(f):
    checks = [
        (f["age_days"] is None, "No uploaded files, so age is unknown"),
        (f["age_days"] is not None and f["age_days"] < 30, "Package is less than 30 days old"),
        (f["release_count"] == 1, "Only one release"),
        (not f["has_repo_link"], "No source repository link"),
        (not f["has_author"], "No author or maintainer listed"),
        (f["description_length"] < 100, "Very short or missing description"),
        (f["is_yanked"], "Latest release was withdrawn (yanked)"),
        (f["known_vulnerabilities"] > 0, "Has known vulnerabilities (a flaw, not proof of malice)"),
    ]
    return [message for triggered, message in checks if triggered]


def main():
    if len(sys.argv) != 2:
        sys.exit("Usage: python -m depsentinel.metadata <package>")
    try:
        features = extract_features(get_metadata(sys.argv[1]))
    except (FetchError, httpx.HTTPError) as e:
        sys.exit(f"INSUFFICIENT EVIDENCE: {e}")
    for key, value in features.items():
        print(f"{key:24}: {value}")
    signals = find_signals(features)
    print(f"\nSignals: {len(signals)}")
    for signal in signals:
        print("  -", signal)


if __name__ == "__main__":
    main()