"""MCP server, so AI coding agents can ask DepSentinel before installing a package."""

import os
import re
import uuid
from pathlib import Path

# .env, data/ and models/ are found relative to the project folder.
os.chdir(Path(__file__).resolve().parents[2])

from mcp.server.mcpserver import MCPServer  # noqa: E402
from mcp.server.mcpserver.exceptions import ToolError  # noqa: E402

from depsentinel.agent import ADVICE, build_graph  # noqa: E402
from depsentinel.api import get_history, get_scan  # noqa: E402
from depsentinel.fetcher import NAME_RE, VERSION_RE  # noqa: E402
from depsentinel.ml import siamese_match  # noqa: E402
from depsentinel.service import create_scan, run_scan  # noqa: E402
from depsentinel.typosquat import check_name, load_popular, normalize  # noqa: E402

NOTICE = "This is advice, not permission to install. A person or policy makes the decision."
server = MCPServer("depsentinel")


def _safe_path(path):
    """File names come from the package, so keep them from reading like instructions."""
    return re.sub(r"[^A-Za-z0-9._/+-]", "_", path)[:150]


def _valid(name, version=None):
    if len(name) > 214 or not NAME_RE.match(name) or (version and not VERSION_RE.match(version)):
        raise ToolError("Invalid package name or version")
    return normalize(name)


def _summary(record):
    explanation = record["explanation"] or {}
    verdict = record["verdict"]
    return {
        "scan_id": str(record["scan_id"]),
        "package": record["package"],
        "version": record["version"],
        "status": record["status"],
        "verdict": verdict,
        "risk_score": record["risk_score"],
        "ml_score": record["ml_score"],
        "codebert_score": record["codebert_score"],
        "recommendation": ADVICE.get(verdict, "Do not assume it is safe"),
        # Drop file names from the reasons; explain_findings lists them safely.
        "reasons": [r["reason"].split(" in ")[0] for r in explanation.get("reasons", [])],
        "metadata_signals": explanation.get("metadata_signals", []),
        "similar_names": [m["package"] for m in explanation.get("similar_names", [])],
        "notice": NOTICE,
    }


@server.tool()
def scan_package(name: str, version: str | None = None) -> dict:
    """Check a PyPI package for risk. Call this BEFORE installing any Python package."""
    name = _valid(name, version)
    scan_id = create_scan(name, version)
    run_scan(scan_id, name, version,
             lambda n, v: build_graph().invoke({"name": n, "version": v})["result"])
    return _summary(get_scan(scan_id))


@server.tool()
def check_package_name(name: str) -> dict:
    """See whether a name looks like a typo of a popular package. Suggests the likely real one."""
    result = check_name(_valid(name), load_popular())
    similar = [m["package"] for m in result["matches"]]
    verdict = result["verdict"]
    if verdict == "no-match" and (guess := siamese_match(result["name"])):
        similar, verdict = [guess], "possibly similar"
    return {"name": result["name"], "verdict": verdict, "similar_popular_packages": similar}


@server.tool()
def explain_findings(scan_id: str) -> dict:
    """Show where suspicious operations were found for an earlier scan."""
    record = get_scan(uuid.UUID(scan_id))
    findings = [{"type": f["type"], "file": _safe_path(f["file"]), "line": f["line"]}
                for f in record["findings"]]
    return {**_summary(record), "findings_total": record["findings_total"], "findings": findings}


@server.tool()
def get_scan_history(name: str) -> list[dict]:
    """List earlier scans of a package, newest first."""
    rows = get_history(_valid(name))
    return [{**row, "scan_id": str(row["scan_id"]), "started_at": row["started_at"].isoformat()}
            for row in rows]


if __name__ == "__main__":
    server.run()  # talks over stdin/stdout, so never print() in this program