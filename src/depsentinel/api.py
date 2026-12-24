"""REST API. Start with: python -m uvicorn depsentinel.api:app --reload"""

import uuid

from fastapi import BackgroundTasks, FastAPI, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from depsentinel.fetcher import NAME_RE, VERSION_RE
from depsentinel.service import create_scan, engine, run_scan
from depsentinel.tables import Finding, ModelPrediction, Package, RiskAssessment, Scan
from depsentinel.typosquat import normalize

app = FastAPI(title="DepSentinel")


class ScanRequest(BaseModel):
    name: str = Field(max_length=214, pattern=NAME_RE.pattern)
    version: str | None = Field(default=None, max_length=100, pattern=VERSION_RE.pattern)


@app.get("/api/v1/health")
def health():
    with Session(engine) as session:
        session.execute(text("SELECT 1"))
    return {"status": "ok"}


@app.post("/api/v1/scan", status_code=202)
def start_scan(request: ScanRequest, background: BackgroundTasks):
    name = normalize(request.name)
    scan_id = create_scan(name, request.version)
    background.add_task(run_scan, scan_id, name, request.version)
    return {"scan_id": scan_id, "status": "queued"}


@app.get("/api/v1/scan/{scan_id}")
def get_scan(scan_id: uuid.UUID):
    with Session(engine) as session:
        record = session.get(Scan, scan_id)
        if not record:
            raise HTTPException(404, "Scan not found")
        risk = session.scalar(select(RiskAssessment).where(RiskAssessment.scan_id == scan_id))
        predictions = session.scalars(select(ModelPrediction).where(ModelPrediction.scan_id == scan_id))
        scores = {p.model_name: p.probability for p in predictions}
        where = Finding.scan_id == scan_id
        findings = session.scalars(select(Finding).where(where).order_by(Finding.id).limit(20)).all()
        return {
            "scan_id": scan_id,
            "package": session.get(Package, record.package_id).package_name,
            "version": record.version,
            "status": record.status,
            "error": record.error,
            "verdict": risk.verdict if risk else None,
            "risk_score": risk.risk_score if risk else None,
            "ml_score": scores.get("xgboost"),
            "codebert_score": scores.get("codebert"),
            "explanation": risk.explanation if risk else None,
            "findings_total": session.scalar(select(func.count()).select_from(Finding).where(where)),
            "findings": [{"type": f.finding_type, "file": f.file_path, "line": f.line_number,
                          "evidence": f.evidence} for f in findings],
        }


def _find_package(session, name):
    package = session.scalar(select(Package).where(Package.package_name == normalize(name)))
    if not package:
        raise HTTPException(404, "Package has never been scanned")
    return package


@app.get("/api/v1/package/{name}")
def get_package(name: str):
    with Session(engine) as session:
        package = _find_package(session, name)
        return {"name": package.package_name, "ecosystem": package.ecosystem,
                "first_seen_at": package.first_seen_at}


@app.get("/api/v1/package/{name}/history")
def get_history(name: str):
    with Session(engine) as session:
        package = _find_package(session, name)
        rows = session.execute(
            select(Scan, RiskAssessment)
            .outerjoin(RiskAssessment, RiskAssessment.scan_id == Scan.id)
            .where(Scan.package_id == package.id)
            .order_by(Scan.started_at.desc())
            .limit(50)
        ).all()
        return [{"scan_id": s.id, "version": s.version, "status": s.status, "started_at": s.started_at,
                 "verdict": r.verdict if r else None, "risk_score": r.risk_score if r else None}
                for s, r in rows]