from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.db import crud

router = APIRouter()

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}


def _findings_from_result(result: dict) -> list:
    if not result:
        return []

    meta_mode = (result.get("_meta") or {}).get("mode", "lab")
    nuclei = result.get("nuclei") or {}

    if meta_mode == "real":
        sources = [("Target", nuclei.get("target"))]
    else:
        sources = [("Juice Shop", nuclei.get("nuclei_juice")), ("DVWA", nuclei.get("nuclei_dvwa"))]

    out = []
    for label, section in sources:
        if not section or section.get("error") or section.get("skipped"):
            continue
        for f in section.get("findings") or []:
            out.append({
                "source": label,
                "name": f.get("name") or f.get("template_id"),
                "template_id": f.get("template_id"),
                "severity": (f.get("severity") or "unknown").lower(),
                "cvss_score": f.get("cvss_score"),
                "cve_id": f.get("cve_id"),
                "matched_at": f.get("matched_at"),
            })
    return out


@router.get("/vulnerabilities")
def list_vulnerabilities(db: Session = Depends(get_db)):
    records = crud.list_finished_scans_full(db)

    out = []
    for r in records:
        for f in _findings_from_result(r.result):
            out.append({
                "job_id": r.id,
                "target": r.target,
                "scanned_at": r.finished_at.isoformat() if r.finished_at else None,
                **f,
            })

    out.sort(key=lambda x: x["scanned_at"] or "", reverse=True)
    out.sort(key=lambda x: SEVERITY_ORDER.get(x["severity"], 5))

    return {"count": len(out), "findings": out}
