from depsentinel import agent


def run(monkeypatch, verdict):
    calls = []
    fake = {"name": "x", "version": "1", "verdict": verdict, "findings": []}
    monkeypatch.setattr(agent, "scan", lambda name, version: fake)
    monkeypatch.setattr(agent, "investigate",
                        lambda *a: calls.append(a) or {"snippets": [], "wheel_only": [], "wheel_score": 0})
    return agent.build_graph().invoke({"name": "x"}), calls


def test_low_risk_skips_investigation(monkeypatch):
    state, calls = run(monkeypatch, "LOW RISK")
    assert calls == [] and state["needs_review"] is False


def test_medium_risk_is_investigated(monkeypatch):
    state, calls = run(monkeypatch, "MEDIUM RISK")
    assert len(calls) == 1 and state["needs_review"] is True