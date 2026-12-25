"""Run a scan in the background and save the results."""

from datetime import datetime

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from depsentinel.db import get_engine
from depsentinel.scanner import scan
from depsentinel.tables import Finding, ModelPrediction, Package, RiskAssessment, Scan

engine = get_engine()


def _clean(text):
    return text.replace("\x00", "")  # PostgreSQL text cannot hold NUL characters


def create_scan(name, version):
    with Session(engine) as session, session.begin():
        session.execute(insert(Package).values(package_name=name, ecosystem="pypi").on_conflict_do_nothing())
        package = session.scalar(select(Package).where(Package.package_name == name))
        record = Scan(package_id=package.id, version=version)
        session.add(record)
        session.flush()
        return record.id


def save_result(scan_id, result):
    with Session(engine) as session, session.begin():
        record = session.get(Scan, scan_id)
        record.status, record.completed_at = "completed", datetime.now()
        record.version = result.get("version", record.version)
        session.add(RiskAssessment(
            scan_id=scan_id,
            risk_score=result.get("score"),
            verdict=result["verdict"],
            explanation={
                "reasons": [{"points": p, "reason": r} for p, r in result.get("reasons", [])],
                "metadata_signals": result.get("signals", []),
                "similar_names": result.get("matches", []),
                "siamese_suggestion": result.get("similar"),
                "unread_files": result.get("unread"),
                "note": result.get("error"),
            },
        ))
        session.add_all(
            Finding(scan_id=scan_id, finding_type=f["category"], file_path=_clean(f["file"]),
                    line_number=f["line"], evidence=_clean(f["evidence"]))
            for f in result.get("findings", [])[:1000]
        )
        probability = result.get("ml_score")
        if probability is not None:
            record.model_version = "xgboost-v1"
            session.add(ModelPrediction(
                scan_id=scan_id, model_name="xgboost", probability=probability,
                prediction="malicious" if probability >= 0.5 else "benign"))
        deep = result.get("codebert_score")
        if deep is not None:
            session.add(ModelPrediction(
                scan_id=scan_id, model_name="codebert", probability=deep,
                prediction="malicious" if deep >= 0.5 else "benign"))


def run_scan(scan_id, name, version, scan_function=scan):
    try:
        with Session(engine) as session, session.begin():
            session.get(Scan, scan_id).status = "running"
        save_result(scan_id, scan_function(name, version))
    except Exception as e:  # a background job must never stay "running" forever
        with Session(engine) as session, session.begin():
            record = session.get(Scan, scan_id)
            record.status, record.completed_at = "failed", datetime.now()
            record.error = f"{type(e).__name__}: {e}"[:500]