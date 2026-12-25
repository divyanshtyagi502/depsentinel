"""Scan the dependencies listed in a file. Exit code 1 means the build should fail."""

import sys
import tomllib
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement

from depsentinel.scanner import scan


def read_requirements(path):
    path = Path(path)
    if path.name == "pyproject.toml":
        project = tomllib.loads(path.read_text(encoding="utf-8"))["project"]
        return project.get("dependencies", [])
    lines = path.read_text(encoding="utf-8").splitlines()
    cleaned = (line.split(" #")[0].split(" --")[0].rstrip("\\").strip() for line in lines)
    return [line for line in cleaned if line and not line.startswith(("#", "-"))]


def pinned_version(requirement):
    specs = list(requirement.specifier)
    if len(specs) == 1 and specs[0].operator == "==" and "*" not in specs[0].version:
        return specs[0].version
    return None


def decide(result):
    """'error' fails the build, 'warning' only asks for attention."""
    if result["verdict"] == "HIGH RISK":
        return "error"
    if "error" in result and result.get("matches"):  # unavailable AND looks like a typo
        return "error"
    return None if result["verdict"] == "LOW RISK" else "warning"


def check(line):
    try:
        requirement = Requirement(line)
        if requirement.url:
            return "warning", "A direct URL dependency was not scanned"
        result = scan(requirement.name, pinned_version(requirement))
    except InvalidRequirement:
        return "warning", "A line could not be understood and was not scanned"
    except Exception as e:
        return "warning", f"{requirement.name}: scan failed ({type(e).__name__})"
    message = f"{requirement.name}: {result['verdict']}"
    if result.get("score") is not None:
        message += f" (score {result['score']})"
    if "error" in result and result.get("matches"):
        message += f", did you mean {result['matches'][0]['package']}?"
    return decide(result), message


def main():
    if len(sys.argv) < 2:
        sys.exit("Usage: python -m depsentinel.ci <requirements.txt or pyproject.toml> ...")
    failed = 0
    for path in sys.argv[1:]:
        print(f"Scanning {path}")
        for line in read_requirements(path):
            level, message = check(line)
            # "::error::" and "::warning::" become highlighted notes on GitHub.
            print(f"::{level}::{message}" if level else message, flush=True)
            failed += level == "error"
    print(f"{failed} blocked package(s)")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()