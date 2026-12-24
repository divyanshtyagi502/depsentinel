"""LangGraph workflow: scan, investigate only if doubtful, then recommend."""

import sys
from typing import TypedDict

from langgraph.graph import END, START, StateGraph

from depsentinel.investigate import investigate
from depsentinel.scanner import scan

ADVICE = {
    "LOW RISK": "Allow with normal caution",
    "MEDIUM RISK": "Review before installing",
    "HIGH RISK": "Block until a person has reviewed it",
    "INSUFFICIENT EVIDENCE": "Do not assume it is safe",
}


class State(TypedDict, total=False):
    name: str
    version: str | None
    result: dict
    evidence: dict
    recommendation: str
    needs_review: bool


def scan_node(state):
    return {"result": scan(state["name"], state.get("version"))}


def route(state):
    result = state["result"]
    # Nothing to dig into if the download failed or the result is clearly low.
    if "error" in result or result["verdict"] == "LOW RISK":
        return "report"
    return "investigate"


def investigate_node(state):
    result = state["result"]
    try:
        evidence = investigate(result["name"], result["version"], result["findings"])
    except Exception as e:  # a failed investigation must not hide the first result
        return {"evidence": {"error": f"{type(e).__name__}: {e}"}}
    # Investigation can raise a verdict, never lower it.
    if (evidence["wheel_score"] or 0) >= 70:
        result = {**result, "verdict": "HIGH RISK"}
    return {"evidence": evidence, "result": result}


def report_node(state):
    verdict = state["result"]["verdict"]
    return {"recommendation": ADVICE[verdict], "needs_review": verdict != "LOW RISK"}


def build_graph():
    graph = StateGraph(State)
    graph.add_node("scan", scan_node)
    graph.add_node("investigate", investigate_node)
    graph.add_node("report", report_node)
    graph.add_edge(START, "scan")
    graph.add_conditional_edges("scan", route, ["investigate", "report"])
    graph.add_edge("investigate", "report")
    graph.add_edge("report", END)
    return graph.compile()


def main():
    if len(sys.argv) not in (2, 3):
        sys.exit("Usage: python -m depsentinel.agent <package> [version]")
    version = sys.argv[2] if len(sys.argv) == 3 else None
    state = build_graph().invoke({"name": sys.argv[1], "version": version})
    result, evidence = state["result"], state.get("evidence")
    print(f"Verdict       : {result['verdict']}  (rule score {result.get('score')})")
    print(f"Recommendation: {state['recommendation']}")
    print(f"Human review  : {'yes' if state['needs_review'] else 'no'}")
    if not evidence:
        print("Investigation : not needed or not possible")
    elif "error" in evidence:
        print(f"Investigation : incomplete ({evidence['error']})")
    else:
        print(f"Only in wheel : {', '.join(evidence['wheel_only']) or 'nothing new'}")
        print("Key lines:")
        for line in evidence["snippets"]:
            print("  ", line)


if __name__ == "__main__":
    main()