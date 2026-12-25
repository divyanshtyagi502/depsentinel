"""Web dashboard in pure Python. Start the API first, then run this with Streamlit."""

import os
import time
from urllib.parse import quote

import httpx
import streamlit as st

API = os.getenv("DEPSENTINEL_API", "http://127.0.0.1:8000/api/v1")
BOXES = {"LOW RISK": st.success, "MEDIUM RISK": st.warning, "HIGH RISK": st.error,
         "INSUFFICIENT EVIDENCE": st.warning}


def call(method, path, **kwargs):
    """Ask the API. Returns None, after showing a message, if something goes wrong."""
    try:
        response = httpx.request(method, API + path, timeout=60, **kwargs)
    except httpx.HTTPError:
        st.error("Cannot reach the API. Start it with: python -m uvicorn depsentinel.api:app")
        return None
    if response.status_code == 404:
        st.info("Nothing found. That package has not been scanned yet.")
    elif response.status_code == 422:
        st.error("That package name or version is not valid.")
    elif response.is_error:
        st.error(f"The API returned error {response.status_code}. Check its terminal.")
    else:
        return response.json()
    return None


def show_report(report):
    st.subheader(f"{report['package']} {report['version'] or ''}")
    if report["status"] != "completed":
        st.error(f"Scan {report['status']}")
        if report["error"]:
            st.text(report["error"])  # st.text never treats content as formatting
        return
    BOXES[report["verdict"]](report["verdict"])
    columns = st.columns(3)
    values = [("Rule score", report["risk_score"]), ("XGBoost", report["ml_score"]),
              ("CodeBERT", report["codebert_score"])]
    for column, (label, value) in zip(columns, values):
        shown = "n/a" if value is None else (value if label == "Rule score" else f"{value:.2f}")
        column.metric(label, shown)

    details = report["explanation"] or {}
    if details.get("note"):
        st.text(details["note"])
    similar = [m["package"] for m in details.get("similar_names", [])]
    if details.get("siamese_suggestion"):
        similar.append(details["siamese_suggestion"])
    if similar:
        st.info("Similar popular packages: " + ", ".join(similar))
    # Tables show package-controlled text as plain data.
    if details.get("reasons"):
        st.write("Why this score")
        st.dataframe(details["reasons"], hide_index=True)
    if details.get("metadata_signals"):
        st.write("Metadata warnings")
        st.dataframe({"warning": details["metadata_signals"]}, hide_index=True)
    if report["findings"]:
        st.write(f"Code findings (first {len(report['findings'])} of {report['findings_total']})")
        st.dataframe(report["findings"], hide_index=True)


def scan_tab():
    name = st.text_input("Package name", placeholder="requests")
    version = st.text_input("Version (optional)")
    if not st.button("Scan", type="primary"):
        return
    if not name.strip():
        st.error("Enter a package name.")
        return
    started = call("POST", "/scan", json={"name": name.strip(), "version": version.strip() or None})
    if not started:
        return
    with st.spinner("Scanning. The first scan can take longer while models load."):
        for _ in range(300):
            report = call("GET", f"/scan/{started['scan_id']}")
            if not report or report["status"] in ("completed", "failed"):
                break
            time.sleep(2)
    if report:
        show_report(report)


def history_tab():
    name = st.text_input("Package to look up", placeholder="requests")
    if not name.strip():
        return
    rows = call("GET", f"/package/{quote(name.strip(), safe='')}/history")
    if not rows:
        return
    st.dataframe(rows, hide_index=True)
    labels = {f"{r['started_at'][:19].replace('T', ' ')}  {r['verdict'] or r['status']}": r["scan_id"]
              for r in rows}
    chosen = st.selectbox("Open a report", list(labels), index=None)
    if chosen and (report := call("GET", f"/scan/{labels[chosen]}")):
        show_report(report)


st.set_page_config(page_title="DepSentinel")
st.title("DepSentinel")
st.caption("Checks PyPI packages before you install them. This is advice, not permission.")
scanning, past = st.tabs(["Scan", "History"])
with scanning:
    scan_tab()
with past:
    history_tab()