import copy
import uuid
import threading
from fastapi import APIRouter, HTTPException, Depends, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session
from fastapi.responses import Response
from app.reports.pdf_report import generate_scan_report_pdf
from app.scanners.orchestrator import (
    run_full_recon,
    modules_for_mode,
    ALLOWED_MODES,
    ALLOWED_NMAP_PROFILES,
    ALLOWED_NUCLEI_SEVERITIES,
)
from app.scanners.fark_motoru import hesapla_fark
from app.agent.tools import is_target_authorized
from app.db.database import SessionLocal, get_db
from app.db import crud
from app.services.tr_translate import (
    nuclei_all_findings,
    translate_findings_cached,
    translate_analysis_to_turkish,
)


def _translate_result_for_lang(result, lang):
    """A Turkish-language copy of `result` with every nuclei/kesh1fg finding's
    `aciklama` translated, or `result` itself unchanged for English. Never
    mutates the caller's own result (that may be the live in-memory job
    dict, reused across every poll, or the DB record's own object)."""
    if lang != "tr" or not result:
        return result
    result_copy = copy.deepcopy(result)
    translate_findings_cached(nuclei_all_findings(result_copy))
    return result_copy

router = APIRouter()


class ScanRequest(BaseModel):
    target: str
    settings: dict | None = None


scan_jobs = {}
scan_jobs_lock = threading.Lock()


def _run_scan_job(job_id, target, settings=None):

    def on_module_done(module_name):
        with scan_jobs_lock:
            scan_jobs[job_id]["progress"][module_name] = "done"

    result = run_full_recon(target, on_module_done=on_module_done, settings=settings)

    db = SessionLocal()
    try:
        previous = crud.get_previous_finished_scan(db, target, job_id)
        result["fark_motoru"] = (
            hesapla_fark(previous.result, result) if previous is not None else None
        )

        with scan_jobs_lock:
            scan_jobs[job_id]["status"] = "finished"
            scan_jobs[job_id]["result"] = result

        crud.finish_scan(db, job_id, result)
    finally:
        db.close()


def _validate_settings(target: str, settings: dict) -> None:
    mode = settings.get("mode", "lab")
    if mode not in ALLOWED_MODES:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid mode: '{mode}'. Must be one of {sorted(ALLOWED_MODES)}.",
        )

    if not target or not target.strip():
        raise HTTPException(status_code=422, detail="'target' cannot be empty.")
    if target.strip().startswith("-"):
        raise HTTPException(
            status_code=422,
            detail="'target' cannot start with '-' (would be misread as a command-line flag by the scanning tools).",
        )

    nmap_profile = settings.get("nmap_profile")
    if nmap_profile and nmap_profile not in ALLOWED_NMAP_PROFILES:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid nmap_profile: '{nmap_profile}'. Must be one of {sorted(ALLOWED_NMAP_PROFILES)}.",
        )

    nuclei_severity = settings.get("nuclei_severity")
    if nuclei_severity:
        invalid = [s for s in nuclei_severity if s not in ALLOWED_NUCLEI_SEVERITIES]
        if invalid:
            raise HTTPException(
                status_code=422,
                detail=(
                    f"Invalid nuclei_severity value(s): {invalid}. "
                    f"Must be a subset of {sorted(ALLOWED_NUCLEI_SEVERITIES)}."
                ),
            )


def _authorize_real_target(target: str, settings: dict) -> None:
    if not settings.get("authorized"):
        raise HTTPException(
            status_code=400,
            detail=(
                "To scan a real target, you must confirm you are authorized "
                "to test it (e.g. it's in a bug bounty program's scope, or "
                "it's your own server)."
            ),
        )

    meta = {
        "mode": "real",
        "target": target,
        "scope": settings.get("scope") or {},
        "authorized": True,
    }
    if not is_target_authorized(target, meta):
        raise HTTPException(
            status_code=400,
            detail=(
                "The target is outside the scope you declared "
                "(settings.scope.include/exclude). Add it to scope.include, "
                "or leave scope empty if you intend to authorize the whole "
                "target."
            ),
        )


@router.post("/scan")
def start_scan(request: ScanRequest, db: Session = Depends(get_db)):
    settings = request.settings or {}
    mode = settings.get("mode", "lab")

    _validate_settings(request.target, settings)

    if mode == "real":
        _authorize_real_target(request.target, settings)

    job_id = str(uuid.uuid4())
    modules = modules_for_mode(mode)

    with scan_jobs_lock:
        scan_jobs[job_id] = {
            "status": "running",
            "progress": {m: "pending" for m in modules},
            "result": None,
        }

    crud.create_scan(db, job_id, request.target)

    thread = threading.Thread(
        target=_run_scan_job,
        args=(job_id, request.target, request.settings),
        daemon=True,
    )
    thread.start()

    return {"job_id": job_id}


@router.get("/scan/status/{job_id}")
def get_scan_status(job_id: str, db: Session = Depends(get_db), lang: str = Query("en", pattern="^(en|tr)$")):
    with scan_jobs_lock:
        job = scan_jobs.get(job_id)

    if job is None:
        record = crud.get_scan(db, job_id)
        if record is None:
            raise HTTPException(status_code=404, detail="This job_id was not found.")
        mode = (record.result or {}).get("_meta", {}).get("mode", "lab") if record.result else "lab"
        modules = modules_for_mode(mode)
        return {
            "status": record.status,
            "progress": {m: "done" for m in modules} if record.status == "finished" else {},
            "percent": 100 if record.status == "finished" else 0,
            "result": _translate_result_for_lang(record.result, lang),
        }

    done_count = sum(1 for v in job["progress"].values() if v == "done")
    total_count = len(job["progress"])
    percent = int((done_count / total_count) * 100)

    return {
        "status": job["status"],
        "progress": job["progress"],
        "percent": percent,
        "result": _translate_result_for_lang(job["result"], lang),
    }


@router.get("/scans")
def get_scan_history(db: Session = Depends(get_db)):
    records = crud.list_scans(db)
    return [
        {
            "job_id": r.id,
            "target": r.target,
            "status": r.status,
            "created_at": r.created_at,
            "finished_at": r.finished_at,
        }
        for r in records
    ]


@router.get("/scans/{job_id}")
def get_scan_detail(job_id: str, db: Session = Depends(get_db), lang: str = Query("en", pattern="^(en|tr)$")):
    record = crud.get_scan(db, job_id)
    if record is None:
        raise HTTPException(status_code=404, detail="This job_id was not found.")

    result = record.result
    analysis = record.analysis
    if lang == "tr" and result:
        # One combined translation call covers both the stored AI analysis
        # (summary, findings, decision steps) and the raw nuclei/kesh1fg
        # finding explanations, exactly like the Turkish PDF report - this
        # page is viewed far less often than the live scan-status poll, so
        # there's no need for the lighter per-finding cache used there.
        result = copy.deepcopy(result)
        analysis = copy.deepcopy(analysis)
        all_findings = nuclei_all_findings(result)
        analysis = translate_analysis_to_turkish(analysis, all_findings)

    return {
        "job_id": record.id,
        "target": record.target,
        "status": record.status,
        "created_at": record.created_at,
        "finished_at": record.finished_at,
        "result": result,
        "analysis": analysis,
    }
@router.get("/scans/{job_id}/report.pdf")
def get_scan_report_pdf(
    job_id: str,
    db: Session = Depends(get_db),
    lang: str = Query("en", pattern="^(en|tr)$"),
):
    record = crud.get_scan(db, job_id)
    if record is None:
        raise HTTPException(status_code=404, detail="This job_id was not found.")
    if record.status != "finished":
        raise HTTPException(status_code=400, detail="The scan hasn't finished yet; a report can't be generated.")

    app_settings = crud.get_or_create_app_settings(db)
    branding = {
        "company_name": app_settings.report_company_name,
        "prepared_by": app_settings.report_prepared_by,
    }
    # lang="tr" translates the AI-generated analysis prose on the fly
    # (see pdf_report._translate_analysis_to_turkish) - the scan's own
    # stored analysis is in English, so this costs one extra Anthropic
    # API call per Turkish PDF download, not per scan.
    pdf_bytes = generate_scan_report_pdf(record, branding=branding, lang=lang)
    suffix = "_tr" if lang == "tr" else ""
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="scan_report_{job_id[:8]}{suffix}.pdf"'},
    )